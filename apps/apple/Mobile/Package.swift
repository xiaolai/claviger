// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ClavigerMobileIndexing",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "ClavigerMobileIndexing", targets: ["ClavigerMobileIndexing"]),
    ],
    targets: [
        .target(
            name: "ClavigerMobileIndexing",
            path: ".",
            exclude: [
                "MobileAttachmentSave.swift",
                "MobileGeneratorView.swift",
                "MobileLargeTypeSheet.swift",
                "MobileMetrics.swift",
                "MobileOTPQRScanner.swift",
                "MobileVault.swift",
                "PasswordProvider.swift",
                "README.md",
                "Support",
                "Tests",
                "project.yml",
                "provider-project.yml",
            ],
            sources: [
                "AutoFillSettingsCoordinator.swift",
                "CredentialIdentityIndexer.swift",
                "LocalVaultFileNaming.swift",
            ]
        ),
        .testTarget(
            name: "ClavigerMobileIndexingTests",
            dependencies: ["ClavigerMobileIndexing"],
            path: "Tests",
            exclude: [
                "MobileEditorUITests.swift",
                "SimulatorSDKProbe.swift",
            ],
            sources: [
                "AutoFillSettingsCoordinatorTests.swift",
                "CredentialIdentityIndexerTests.swift",
                "LocalVaultFileNamingTests.swift",
            ]
        ),
    ]
)
