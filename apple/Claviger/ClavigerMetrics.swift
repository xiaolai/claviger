import AppKit
import SwiftUI

enum ClavigerMetrics {
    struct IconSpec: Sendable {
        let size: CGFloat
        let box: CGFloat
        let weight: Font.Weight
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
        static let keycap: CGFloat = 5
        static let subtle: CGFloat = 6
        static let control: CGFloat = 8
        static let row: CGFloat = 14
        static let panel: CGFloat = 24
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
        static let actionIdle: Double = 0.60
        static let panelBackdrop: Double = 0.65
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
        static let monogramRatio: CGFloat = 0.48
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
        static let editorMinWidth: CGFloat = 520
        static let editorIdealWidth: CGFloat = 560
        static let editorMinHeight: CGFloat = 480
        static let healthMinWidth: CGFloat = 480
        static let healthMinHeight: CGFloat = 360
        static let largeTypeMinWidth: CGFloat = 500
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
        static let itemPaddingV: CGFloat = 8
        static let quickAccessPaddingV: CGFloat = 9
        static let formPaddingV: CGFloat = 3
        static let listInsets = EdgeInsets(top: Spacing.xs, leading: Spacing.sm, bottom: Spacing.xs, trailing: Spacing.sm)
    }

    enum QuickAccess {
        static let width: CGFloat = 620
        static let openHeight: CGFloat = 430
        static let lockedHeight: CGFloat = 220
        static let topOffsetMax: CGFloat = 140
        static let topOffsetRatio: CGFloat = 0.16
        static let lockedPadding: CGFloat = 20
        static let barPaddingH: CGFloat = 18
        static let barPaddingV: CGFloat = 14
        static let sectionPaddingH: CGFloat = 14
        static let chipPaddingH: CGFloat = 10
        static let listPaddingH: CGFloat = 10
        static let footerPaddingV: CGFloat = 9
        static let maxResults: Int = 40
        static let snapDuration: Double = 0.1
        static let autoPasteDelay: Double = 0.14
        static let initialRect = NSRect(x: Control.zero, y: Control.zero, width: width, height: openHeight)
    }
}
