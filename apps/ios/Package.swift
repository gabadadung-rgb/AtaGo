// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AtaGoIos",
    defaultLocalization: "id",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .library(name: "AtaGoSecurity", targets: ["AtaGoSecurity"]),
        .library(name: "AtaGoHal", targets: ["AtaGoHal"]),
        .library(name: "AtaGoApp", targets: ["AtaGoApp"])
    ],
    targets: [
        .target(
            name: "AtaGoSecurity",
            dependencies: []
        ),
        .target(
            name: "AtaGoHal",
            dependencies: []
        ),
        .target(
            name: "AtaGoApp",
            dependencies: ["AtaGoSecurity", "AtaGoHal"],
            resources: [.process("../Resources")]
        ),
        .testTarget(
            name: "AtaGoSecurityTests",
            dependencies: ["AtaGoSecurity"]
        ),
        .testTarget(
            name: "AtaGoHalTests",
            dependencies: ["AtaGoHal"]
        )
    ]
)
