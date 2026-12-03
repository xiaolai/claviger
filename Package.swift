// swift-tools-version: 6.0
import Foundation
import PackageDescription

let environment = ProcessInfo.processInfo.environment
let nativeArchive = environment["CLAVIGER_NATIVE_ARCHIVE"] ?? ".native-build/rust/release/libclaviger_native_sdk.a"
let nshArchive = environment["CLAVIGER_NSH_ARCHIVE"]
let fixtureSettings: [SwiftSetting] = environment["CLAVIGER_FIXTURE_BUILD"] == "1" ? [.define("CLAVIGER_FIXTURE_BUILD")] : []
let writeSettings: [SwiftSetting] = environment["CLAVIGER_WRITE_BUILD"] == "1" ? [.define("CLAVIGER_WRITE_BUILD")] : []
let nshSettings: [SwiftSetting] = nshArchive != nil ? [.define("CLAVIGER_NSH_BUILD")] : []
let nshLinkerSettings: [LinkerSetting] = nshArchive.map { archive in
    [.unsafeFlags([archive]), .linkedLibrary("iconv")] +
        ["AppKit", "Carbon", "CoreGraphics", "CoreText", "ImageIO", "IOKit", "IOSurface", "Network", "QuartzCore"]
        .map { .linkedFramework($0) }
} ?? []

let package = Package(
    name: "Claviger",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "Claviger", targets: ["Claviger"]),
        .executable(name: "claviger-cli", targets: ["ClavigerCLI"]),
    ],
    targets: [
        .target(name: "CClavigerSDK", path: "apple/Support"),
        .target(name: "CClavigerNSH", path: "apple/NSHSupport"),
        .target(name: "ClavigerCore", dependencies: ["CClavigerSDK"], path: "apple/ClavigerCore",
                swiftSettings: fixtureSettings + writeSettings,
                linkerSettings: [.unsafeFlags([nativeArchive]), .linkedFramework("Security"), .linkedFramework("SystemConfiguration")]),
        .executableTarget(name: "Claviger",
                          dependencies: nshArchive != nil ? ["ClavigerCore", "CClavigerNSH"] : ["ClavigerCore"],
                          path: "apple", exclude: ["Support", "NSHSupport", "ClavigerCore", "ClavigerTests", "ClavigerUITests", "Mobile", "CredentialProvider", "README.md"] + (nshArchive == nil ? ["ClavigerNSH"] : []),
                          swiftSettings: fixtureSettings + nshSettings + writeSettings,
                          linkerSettings: nshLinkerSettings),
        .executableTarget(name: "ClavigerCLI", dependencies: ["ClavigerCore"], path: "cli/Sources",
                          swiftSettings: fixtureSettings),
        .testTarget(name: "ClavigerTests", dependencies: ["ClavigerCore"], path: "apple/ClavigerTests",
                    swiftSettings: fixtureSettings + writeSettings),
    ]
)
