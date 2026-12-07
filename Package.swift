// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Yikes",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Yikes", targets: ["Yikes"]),
    ],
    targets: [
        .target(name: "YikesCore"),
        .executableTarget(name: "Yikes", dependencies: ["YikesCore"]),
        // Endpoint Security system extension. Needs the ES entitlement and a provisioning profile to run.
        .executableTarget(
            name: "YikesExtension",
            dependencies: ["YikesCore"],
            linkerSettings: [.linkedLibrary("EndpointSecurity"), .linkedLibrary("bsm")]
        ),
        .testTarget(name: "YikesCoreTests", dependencies: ["YikesCore"]),
    ],
    swiftLanguageModes: [.v5]
)
