// swift-tools-version:5.9
// @author kongweiguang

import PackageDescription

// A single executable target. The helper is deliberately small: it owns the
// macOS-only APIs (LaunchServices, CGWindowList, ScreenCaptureKit) and exposes
// them only through the versioned stdio protocol implemented in Rust.
let package = Package(
    name: "TaoVMAppsHelper",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "taovm-apps-helper", targets: ["TaoVMAppsHelper"])
    ],
    targets: [
        .executableTarget(
            name: "TaoVMAppsHelper",
            path: "Sources/TaoVMAppsHelper"
        )
    ]
)
