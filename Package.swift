// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Claude-Guard",
    platforms: [.macOS(.v12)],
    products: [.executable(name: "claude-proxy-guard", targets: ["claude-proxy-guard"])],
    targets: [
        .target(name: "GuardCore"),
        .executableTarget(name: "claude-proxy-guard", dependencies: ["GuardCore"]),
        .testTarget(name: "GuardCoreTests", dependencies: ["GuardCore"], resources: [.copy("Fixtures")])
    ]
)
