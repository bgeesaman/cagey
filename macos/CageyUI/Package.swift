// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CageyUI",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "cagey-ui", targets: ["CageyUI"])
    ],
    targets: [
        .executableTarget(
            name: "CageyUI",
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        )
    ]
)
