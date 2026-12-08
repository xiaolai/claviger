import AppKit
import SwiftUI

enum ClavigerMetrics {
    struct IconSpec: Sendable {
        let size: CGFloat
        let box: CGFloat
        let weight: Font.Weight

        var nsWeight: NSFont.Weight {
            switch weight {
            case .ultraLight: return .ultraLight
            case .thin: return .thin
            case .light: return .light
            case .medium: return .medium
            case .semibold: return .semibold
            case .bold: return .bold
            case .heavy: return .heavy
            case .black: return .black
            default: return .regular
            }
        }
    }

    enum Spacing {
        static let none: CGFloat = 0
        static let xxs: CGFloat = 2
        static let xs: CGFloat = 4
        static let tight: CGFloat = 6
        static let sm: CGFloat = 8
        static let md: CGFloat = 12
        static let lg: CGFloat = 16
        static let xl: CGFloat = 24
        static let xxl: CGFloat = 32
    }

    enum Inset {
        static let standard: CGFloat = Spacing.md
    }

    enum Radius {
        static let keycap: CGFloat = 6
        static let subtle: CGFloat = 6
        static let control: CGFloat = 8
        static let card: CGFloat = 10
        static let row: CGFloat = 12
        static let panel: CGFloat = 20
        static let pill: CGFloat = 999
    }

    enum Stroke {
        static let hairline: CGFloat = 0.5
        static let totpRing: CGFloat = 2
        static let totpRingTabletop: CGFloat = 3
    }

    enum Opacity {
        static let hidden: Double = 0
        static let surfaceSubtle: Double = 0.08
        static let chipSelected: Double = 0.09
        static let keycapBorder: Double = 0.10
        static let panelBorder: Double = 0.12
        static let badgeTint: Double = 0.14
        static let half: Double = 0.50
        static let cardBorder: Double = 0.55
        static let actionIdle: Double = 0.60
        static let panelBackdrop: Double = 0.65
        static let glassTint: Double = 0.25
        static let full: Double = 1.0
    }

    enum Shadow {
        static let keycapRadius: CGFloat = 0.5
        static let keycapOffsetY: CGFloat = 0.5
        static let keycapOpacity: Double = Opacity.surfaceSubtle
    }

    enum Typography {
        static let micro: CGFloat = 10
        static let keycap: CGFloat = 10.5
        static let captionCompact: CGFloat = 11
        static let rowSubtitle: CGFloat = 11.5
        static let chip: CGFloat = 12
        static let rowTitle: CGFloat = 13.5
        static let spotlightSearch: CGFloat = 22
        static let largeTypeGlyph: CGFloat = 28
        static let tabletopTOTP: CGFloat = 28

        static let microFont = Font.system(size: micro, design: .monospaced)
        static let microSemiboldDigit = Font.system(size: micro, weight: .semibold).monospacedDigit()
        static let keycapFont = Font.system(size: keycap, weight: .medium, design: .rounded)
        static let quickAccessOTPFont = Font.system(size: captionCompact, weight: .semibold, design: .monospaced).monospacedDigit()
        static let captionCompactFont = Font.system(size: captionCompact)
        static let captionCompactMedium = Font.system(size: captionCompact, weight: .medium)
        static let rowSubtitleFont = Font.system(size: rowSubtitle)
        static let chipRegular = Font.system(size: chip, weight: .regular)
        static let chipMedium = Font.system(size: chip, weight: .medium)
        static let rowTitleFont = Font.system(size: rowTitle, weight: .medium)
        static let spotlightSearchFont = Font.system(size: spotlightSearch, weight: .regular)
        static let largeTypeGlyphFont = Font.system(size: largeTypeGlyph, weight: .bold, design: .monospaced)
        static let tabletopTOTPFont = Font.system(size: tabletopTOTP, weight: .bold, design: .monospaced).monospacedDigit()
    }

    enum Icon {
        static let xs = IconSpec(size: 11, box: 14, weight: .medium)
        static let sm = IconSpec(size: 13, box: 18, weight: .regular)
        static let action = IconSpec(size: 14, box: 24, weight: .regular)
        static let headerAction = IconSpec(size: 15, box: 28, weight: .regular)
        static let search = IconSpec(size: 18, box: 22, weight: .medium)
        static let menuBar: CGFloat = 18
        static let appSm: CGFloat = 32
        static let appMd: CGFloat = 48
        static let appLg: CGFloat = 64
    }

    enum Badge {
        static let row: CGFloat = 32
        static let inspector: CGFloat = 40
        static let cornerRatio: CGFloat = 0.24
        static let glyphRatio: CGFloat = 0.45
        static let brandGlyphRatio: CGFloat = 0.58
        static let monogramRatio: CGFloat = 0.48
        static let brandBorderLightOpacity: Double = 0.10
        static let brandBorderDarkOpacity: Double = 0.16
        static let brandDarkNeutralFill = Color(red: 43.0 / 255.0, green: 48.0 / 255.0, blue: 58.0 / 255.0)
        static let brandDarkInk = Color(red: 17.0 / 255.0, green: 24.0 / 255.0, blue: 39.0 / 255.0)
        static let palette: [Color] = [.blue, .teal, .purple, .orange, .pink, .indigo]
    }

    enum TOTP {
        static let ringSize: CGFloat = Control.totpRingSize
        static let ringStroke: CGFloat = Stroke.totpRing
        static let tabletopRingSize: CGFloat = 40
        static let tabletopRingStroke: CGFloat = Stroke.totpRingTabletop
        static let expiringThresholdSec: Int = 5
    }

    enum Foldable {
        static let creaseSafetyMargin: CGFloat = 12
        static let minVirtualCreaseGutter: CGFloat = 16
        static let thumbBarHeight: CGFloat = 56
        static let compactBreakpoint: CGFloat = 600
        static let wideTripleBreakpoint: CGFloat = 840
        static let bookLeftMinWidth: CGFloat = 260
        static let bookRightMinWidth: CGFloat = 300
        static let actionTileMinHeight: CGFloat = 52
        static let revealAutoHideSeconds: Int = 30
    }

    enum Control {
        static let zero: CGFloat = 0
        static let totpRingSize: CGFloat = 24
        static let notesMinLines: Int = 3
        static let notesMaxLines: Int = 6
        static let menuBarIconSize = NSSize(width: Icon.menuBar, height: Icon.menuBar)
    }

    enum LargeType {
        static let cellMinWidth: CGFloat = 34
        static let cellMaxWidth: CGFloat = 44
        static let cellBoxMinWidth: CGFloat = 32
        static let cellBoxMinHeight: CGFloat = 46
        static let gridSpacing: CGFloat = 10
        static let scrollMaxHeight: CGFloat = 280
    }

    enum Window {
        static let defaultWidth: CGFloat = 1120
        static let defaultHeight: CGFloat = 720
        static let minOpenWidth: CGFloat = 1020
        static let minLockedWidth: CGFloat = 700
        static let minHeight: CGFloat = 560
    }

    enum Columns {
        static let sidebarMin: CGFloat = 200
        static let sidebarIdeal: CGFloat = 220
        static let sidebarMax: CGFloat = 260
        static let listMin: CGFloat = 280
        static let listIdeal: CGFloat = 320
        static let listMax: CGFloat = 360
        static let inspectorMin: CGFloat = 480
        static let inspectorIdeal: CGFloat = 560
    }

    enum Sheet {
        static let compactMinWidth: CGFloat = 360
        static let compactIdealWidth: CGFloat = 420
        static let compactMinHeight: CGFloat = 240
        static let compactIdealHeight: CGFloat = 280
        static let lifecycleMinHeight: CGFloat = 260
        static let lifecycleIdealHeight: CGFloat = 320
        static let touchIDMinHeight: CGFloat = 240
        static let touchIDIdealHeight: CGFloat = 280
        static let verificationMinHeight: CGFloat = 240
        static let verificationIdealHeight: CGFloat = 280
        static let generatorMinHeight: CGFloat = 380
        static let generatorIdealHeight: CGFloat = 440
        static let attachmentProofMinHeight: CGFloat = 240
        static let attachmentProofIdealHeight: CGFloat = 300
        static let editorMinWidth: CGFloat = 520
        static let editorIdealWidth: CGFloat = 560
        static let editorMinHeight: CGFloat = 480
        static let editorIdealHeight: CGFloat = 560
        static let healthMinWidth: CGFloat = 480
        static let healthIdealWidth: CGFloat = 560
        static let healthMinHeight: CGFloat = 360
        static let healthIdealHeight: CGFloat = 460
        static let largeTypeMinWidth: CGFloat = 500
        static let largeTypeIdealWidth: CGFloat = 540
        static let largeTypeMinHeight: CGFloat = 300
        static let largeTypeIdealHeight: CGFloat = 380
        static let authFormMaxWidth: CGFloat = 420
    }

    enum Popover {
        static let generatorWidth: CGFloat = 320
        static let generatorHeight: CGFloat = 360
        static let syncStatusWidth: CGFloat = 260
        static let syncStatusHeight: CGFloat = 170
    }

    enum Row {
        static let sidebarMinHeight: CGFloat = 30
        static let settingsCategoryMinHeight: CGFloat = 36
        static let settingsCategoryPaddingV: CGFloat = 6
        static let itemMinHeight: CGFloat = 52
        static let itemWithReasonMinHeight: CGFloat = 64
        static let itemPaddingV: CGFloat = 8
        static let quickAccessPaddingV: CGFloat = 9
        static let formPaddingV: CGFloat = 3
        static let inspectorPaddingH: CGFloat = 14
        static let inspectorPaddingV: CGFloat = 10
        static let inspectorLabelMaxWidth: CGFloat = 160
        static let inspectorTitleLineLimit: Int = 2
        static let historyTimestampMaxWidth: CGFloat = 150
        static let listInsets = EdgeInsets(top: Spacing.xs, leading: Spacing.sm, bottom: Spacing.xs, trailing: Spacing.sm)
    }

    enum QuickAccess {
        static let width: CGFloat = 620
        static let openHeight: CGFloat = 430
        static let lockedHeight: CGFloat = 256
        static let lockedHeightWithPIN: CGFloat = 304
        static let topOffsetMax: CGFloat = 140
        static let topOffsetRatio: CGFloat = 0.16
        static let lockedPadding: CGFloat = 20
        static let barPaddingH: CGFloat = 18
        static let barPaddingV: CGFloat = 14
        static let sectionPaddingH: CGFloat = 14
        static let chipPaddingH: CGFloat = 10
        static let listPaddingH: CGFloat = 10
        static let footerPaddingV: CGFloat = 9
        static let actionBarPaddingH: CGFloat = 14
        static let actionBarPaddingV: CGFloat = 8
        static let actionPillPaddingH: CGFloat = 8
        static let actionPillPaddingV: CGFloat = 4
        static let otpRingSize: CGFloat = 15
        static let otpRingStroke: CGFloat = 1.75
        static let scrollBottomMargin: CGFloat = Spacing.sm
        static let scrollBottomFadeHeight: CGFloat = 12
        static let footerMinScaleFactor: CGFloat = 0.85
        static let peekLabelMaxWidth: CGFloat = 110
        static let maxResults: Int = 40
        static let snapDuration: Double = 0.1
        static let focusReinforceDelay: Double = 0.05
        static let focusSettleDelay: Double = 0.14
        static let focusFailClosedDelay: Double = 0.35
        static let nativeFieldHeight: CGFloat = 24
        static let searchFieldHeight: CGFloat = 30
        static let autoPasteDelay: Double = 0.15
        static let focusHandoffPollIntervalMs: Int = 15
        static let focusHandoffRetryDelayMs: Int = 60
        static let focusHandoffSettleDelayMs: Int = 50
        static let focusHandoffTimeoutMs: Int = 600
        static let externalAppFallbackMaxAge: TimeInterval = 15.0
        static let extensionActiveTabMaxAge: TimeInterval = 600
        static let clipboardRestoreDelay: Double = 0.24
        static let initialRect = NSRect(x: Control.zero, y: Control.zero, width: width, height: openHeight)
    }

    enum HUD {
        static let maxWidth: CGFloat = 520
        static let minHeight: CGFloat = 40
        static let paddingH: CGFloat = 16
        static let paddingV: CGFloat = 10
        static let bottomOffset: CGFloat = 72
        static let shadowRadius: CGFloat = 14
        static let shadowOffsetY: CGFloat = 6
        static let shadowOpacity: Double = 0.20
        static let copyDuration: Double = 1.9
        static let actionDuration: Double = 5.5
        static let vaultToastDuration: Double = 2.4
    }

    enum NSH {
        static let barPaddingH: CGFloat = Spacing.lg
        static let barPaddingV: CGFloat = Spacing.tight
        static let sectionPaddingH: CGFloat = 18
        static let statusPadding: CGFloat = 10
        static let disclosureSpacing: CGFloat = 14
        static let disclosureStackSpacing: CGFloat = 10
        static let disclosureMaxHeight: CGFloat = 140
        static let sheetPadding: CGFloat = 22
        static let sheetPaddingCompact: CGFloat = 20
        static let sheetSpacing: CGFloat = 14
        static let formStackSpacing: CGFloat = 10
        static let lifecycleMinHeight: CGFloat = 140
        static let lifecycleMaxHeight: CGFloat = 300
        static let lifecycleWidth: CGFloat = 510
        static let editNotesMinHeight: CGFloat = 120
        static let editWidth: CGFloat = 440
        static let newNoteMinHeight: CGFloat = 110
        static let newScrollMinHeight: CGFloat = 190
        static let newScrollIdealHeight: CGFloat = 260
        static let newScrollIdentityHeight: CGFloat = 430
        static let newScrollMaxHeight: CGFloat = 480
        static let newMinWidth: CGFloat = 480
        static let credentialsWidth: CGFloat = 490
    }
}
