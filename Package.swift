// swift-tools-version: 6.0
import Foundation
import PackageDescription

let environment = ProcessInfo.processInfo.environment
let nativeArchive = environment["CLAVIGER_NATIVE_ARCHIVE"] ?? ".native-build/rust/release/libclaviger_native_sdk.a"
let fixtureSettings: [SwiftSetting] = environment["CLAVIGER_FIXTURE_BUILD"] == "1" ? [.define("CLAVIGER_FIXTURE_BUILD")] : []
let writeSettings: [SwiftSetting] = environment["CLAVIGER_WRITE_BUILD"] == "1" ? [.define("CLAVIGER_WRITE_BUILD")] : []
let appStoreSettings: [SwiftSetting] = environment["CLAVIGER_APP_STORE"] == "1" ? [.define("CLAVIGER_APP_STORE")] : []

let package = Package(
    name: "Claviger",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "Claviger", targets: ["Claviger"]),
        .executable(name: "claviger-cli", targets: ["ClavigerCLI"]),
    ],
    targets: [
        .target(name: "SpinaGenerated", path: "apps/apple/Generated", exclude: ["Localizable.xcstrings"]),
        .target(name: "CClavigerSDK", path: "apps/apple/Support", exclude: ["Localization"]),
        .target(name: "ClavigerCore", dependencies: ["CClavigerSDK", "SpinaGenerated"], path: "apps/apple/ClavigerCore",
                swiftSettings: fixtureSettings + writeSettings + appStoreSettings,
                linkerSettings: [.unsafeFlags([nativeArchive]), .linkedFramework("Security"), .linkedFramework("SystemConfiguration")]),
        .executableTarget(name: "Claviger",
                          dependencies: ["ClavigerCore", "SpinaGenerated"],
                          path: "apps/apple", exclude: ["Support", "ClavigerCore", "ClavigerTests", "ClavigerUITests", "Mobile", "CredentialProvider", "Generated", "README.md", "project.yml"],
                          swiftSettings: fixtureSettings + writeSettings + appStoreSettings),
        .executableTarget(name: "ClavigerCLI", dependencies: ["ClavigerCore"], path: "apps/cli/Sources",
                          swiftSettings: fixtureSettings),
        .testTarget(name: "ClavigerTests", dependencies: ["ClavigerCore", "SpinaGenerated"], path: "apps/apple/ClavigerTests",
                    swiftSettings: fixtureSettings + writeSettings + appStoreSettings),
    ]
)
