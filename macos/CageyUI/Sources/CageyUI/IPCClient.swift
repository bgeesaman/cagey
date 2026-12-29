import CryptoKit
import Darwin
import Foundation

public final class IPCClient: @unchecked Sendable {
    private let sockPath: String
    private let onMessage: @Sendable (UIInboundMessage) -> Void
    private let onConnectionChanged: @Sendable (Bool) -> Void

    private let lock = NSLock()
    private var currentFD: Int32 = -1
    private var stopped: Bool = false
    private let writeQueue = DispatchQueue(label: "com.cagey.ui.ipc.write")

    public init(
        sockPath: String,
        onConnectionChanged: @escaping @Sendable (Bool) -> Void,
        onMessage: @escaping @Sendable (UIInboundMessage) -> Void
    ) {
        self.sockPath = sockPath
        self.onConnectionChanged = onConnectionChanged
        self.onMessage = onMessage
    }

    public func start() {
        let thread = Thread { [weak self] in
            self?.runLoop()
        }
        thread.name = "cagey-ui-ipc-reader"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    public func stop() {
        lock.lock()
        stopped = true
        let fd = currentFD
        currentFD = -1
        lock.unlock()
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            _ = Darwin.close(fd)
        }
    }

    public func send(_ cmd: UIOutboundCommand) {
        writeQueue.async { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            let fd = self.currentFD
            self.lock.unlock()
            guard fd >= 0 else { return }

            guard var data = try? JSONEncoder().encode(cmd) else { return }
            data.append(0x0A) // '\n'
            data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < rawBuf.count {
                    let n = Darwin.write(fd, base.advanced(by: sent), rawBuf.count - sent)
                    if n <= 0 {
                        break
                    }
                    sent += n
                }
            }
        }
    }

    private func isStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func runLoop() {
        let decoder = JSONDecoder()
        while !isStopped() {
            guard let fd = connectUnixSocket(path: sockPath) else {
                onConnectionChanged(false)
                Thread.sleep(forTimeInterval: 0.75)
                continue
            }

            lock.lock()
            if stopped {
                lock.unlock()
                _ = Darwin.close(fd)
                return
            }
            currentFD = fd
            lock.unlock()
            onConnectionChanged(true)

            var buffer = Data()
            var chunk = [UInt8](repeating: 0, count: 8192)

            while !isStopped() {
                let n = Darwin.read(fd, &chunk, chunk.count)
                if n <= 0 {
                    break
                }
                buffer.append(chunk, count: n)
                while let nlIndex = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer.subdata(in: 0..<nlIndex)
                    buffer.removeSubrange(0...nlIndex)
                    if !lineData.isEmpty,
                       let msg = try? decoder.decode(UIInboundMessage.self, from: lineData) {
                        onMessage(msg)
                    }
                }
            }

            lock.lock()
            if currentFD == fd {
                currentFD = -1
            }
            lock.unlock()
            _ = Darwin.close(fd)
            onConnectionChanged(false)

            if !isStopped() {
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
    }

    /// Mirrors `internal/ipc/ipc.go` (`prepareUnixPath`) for socket paths >= 100 bytes.
    public static func effectiveUnixPath(for sockPath: String) -> String {
        if sockPath.utf8.count < 100 {
            return sockPath
        }
        let privDir = (sockPath as NSString).deletingLastPathComponent
        let base = (sockPath as NSString).lastPathComponent
        let digest = SHA256.hash(data: Data(privDir.utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        let prefix10 = String(hex.prefix(10))
        let shortDir = "/tmp/cagey-\(getuid())-\(prefix10)"
        let linkPath = "\(shortDir)/p"

        try? FileManager.default.createDirectory(
            atPath: shortDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        if !FileManager.default.fileExists(atPath: linkPath) {
            try? FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: privDir)
        }
        return "\(linkPath)/\(base)"
    }

    private func connectUnixSocket(path: String) -> Int32? {
        let target = Self.effectiveUnixPath(for: path)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(target.utf8CString)
        let maxSunLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxSunLen else {
            _ = Darwin.close(fd)
            return nil
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
            let rawPtr = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
            for (i, ch) in pathBytes.enumerated() {
                rawPtr[i] = ch
            }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            _ = Darwin.close(fd)
            return nil
        }
        return fd
    }
}
