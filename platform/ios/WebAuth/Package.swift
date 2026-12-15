// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "WebAuth",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "WebAuth",
            targets: ["WebAuth"]
        ),
    ],
    targets: [
        .target(name: "WebAuth"),
    ]
)
