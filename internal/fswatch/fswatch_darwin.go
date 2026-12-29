//go:build darwin

package fswatch

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// FileWatcher uses macOS kqueue EVFILT_VNODE on both the parent directory (catching atomic rename/create)
// and the target file/dir with zero external dependencies.
type FileWatcher struct {
	targetPath string
	isDir      bool
	kq         int
	dirFD      int
	fileFD     int

	mu     sync.Mutex
	closed bool
	stopCh chan struct{}
	doneCh chan struct{}
}

func WatchFile(targetPath string, onChange func()) (*FileWatcher, error) {
	return watch(targetPath, false, onChange)
}

func WatchDir(dirPath string, onChange func()) (*FileWatcher, error) {
	return watch(dirPath, true, onChange)
}

func watch(targetPath string, isDir bool, onChange func()) (*FileWatcher, error) {
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, err
	}
	dirPath := absPath
	if !isDir {
		dirPath = filepath.Dir(absPath)
	}

	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, fmt.Errorf("kqueue: %w", err)
	}
	dirFD, err := syscall.Open(dirPath, syscall.O_EVTONLY, 0)
	if err != nil {
		_ = syscall.Close(kq)
		return nil, fmt.Errorf("open dir %s O_EVTONLY: %w", dirPath, err)
	}

	w := &FileWatcher{
		targetPath: absPath,
		isDir:      isDir,
		kq:         kq,
		dirFD:      dirFD,
		fileFD:     -1,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}

	if err := registerFD(kq, dirFD); err != nil {
		_ = syscall.Close(dirFD)
		_ = syscall.Close(kq)
		return nil, err
	}
	if !isDir {
		w.reopenTargetFileLocked()
	}

	go w.loop(kq, onChange)
	return w, nil
}

func registerFD(kq int, fd int) error {
	ev := syscall.Kevent_t{
		Ident:  uint64(fd),
		Filter: syscall.EVFILT_VNODE,
		Flags:  syscall.EV_ADD | syscall.EV_ENABLE | syscall.EV_CLEAR,
		Fflags: syscall.NOTE_WRITE | syscall.NOTE_EXTEND | syscall.NOTE_ATTRIB | syscall.NOTE_DELETE | syscall.NOTE_RENAME | syscall.NOTE_LINK,
	}
	_, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil)
	return err
}

func (w *FileWatcher) reopenTargetFileLocked() {
	if w.isDir {
		return
	}
	if w.fileFD >= 0 {
		_ = syscall.Close(w.fileFD)
		w.fileFD = -1
	}
	if w.kq < 0 {
		return
	}
	fd, err := syscall.Open(w.targetPath, syscall.O_EVTONLY, 0)
	if err != nil {
		return
	}
	if err := registerFD(w.kq, fd); err != nil {
		_ = syscall.Close(fd)
		return
	}
	w.fileFD = fd
}

func (w *FileWatcher) loop(kq int, onChange func()) {
	defer close(w.doneCh)
	events := make([]syscall.Kevent_t, 4)
	var lastMod time.Time
	var lastSize int64
	if fi, err := os.Stat(w.targetPath); err == nil {
		lastMod = fi.ModTime()
		lastSize = fi.Size()
	}

	timeout := syscall.Timespec{Sec: 0, Nsec: int64(200 * time.Millisecond)}

	for {
		select {
		case <-w.stopCh:
			return
		default:
		}

		n, err := syscall.Kevent(kq, nil, events, &timeout)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			select {
			case <-w.stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}

		triggered := false
		if n > 0 {
			w.mu.Lock()
			if !w.closed {
				w.reopenTargetFileLocked()
			}
			w.mu.Unlock()
			triggered = true
		} else if !w.isDir {
			if fi, err := os.Stat(w.targetPath); err == nil {
				if !fi.ModTime().Equal(lastMod) || fi.Size() != lastSize {
					triggered = true
				}
			}
		}

		if triggered {
			select {
			case <-w.stopCh:
				return
			case <-time.After(35 * time.Millisecond):
			}
			if fi, err := os.Stat(w.targetPath); err == nil {
				lastMod = fi.ModTime()
				lastSize = fi.Size()
			}
			if onChange != nil {
				onChange()
			}
		}
	}
}

func (w *FileWatcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		<-w.doneCh
		return nil
	}
	w.closed = true
	close(w.stopCh)
	kq := w.kq
	w.kq = -1
	w.mu.Unlock()

	if kq >= 0 {
		_ = syscall.Close(kq)
	}
	<-w.doneCh

	w.mu.Lock()
	if w.fileFD >= 0 {
		_ = syscall.Close(w.fileFD)
		w.fileFD = -1
	}
	if w.dirFD >= 0 {
		_ = syscall.Close(w.dirFD)
		w.dirFD = -1
	}
	w.mu.Unlock()
	return nil
}
