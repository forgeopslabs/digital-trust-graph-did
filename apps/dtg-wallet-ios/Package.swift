// swift-tools-version: 6.0

import PackageDescription
import AppleProductTypes

let package = Package(
    name: "DTGWalletApp",
    platforms: [
        .iOS("17.0")
    ],
    products: [
        .iOSApplication(
            name: "DTGWalletApp",
            targets: ["AppModule"],
            bundleIdentifier: "com.digitaltrustgraph.wallet",
            displayVersion: "0.1.0",
            bundleVersion: "1",
            appIcon: .placeholder(icon: .coins),
            accentColor: .presetColor(.green),
            supportedDeviceFamilies: [
                .phone,
                .pad
            ],
            supportedInterfaceOrientations: [
                .portrait,
                .landscapeLeft,
                .landscapeRight,
                .portraitUpsideDown(.when(deviceFamilies: [.pad]))
            ],
            appCategory: .finance
        )
    ],
    targets: [
        .executableTarget(
            name: "AppModule",
            path: ".",
            exclude: [
                ".swiftpm",
                "README.md"
            ]
        )
    ],
    swiftLanguageVersions: [.v6]
)
