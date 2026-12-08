#if canImport(CoreGraphics)
import CoreGraphics
#endif

enum LayoutTestMetrics {
    static let spacingNone: CGFloat = 0
    static let spacingXXS: CGFloat = 2
    static let spacingXS: CGFloat = 4
    static let spacingTight: CGFloat = 6
    static let spacingSM: CGFloat = 8
    static let spacingMD: CGFloat = 12
    static let rowPaddingV: CGFloat = 9
    static let chipPaddingH: CGFloat = 10
    static let sectionPaddingH: CGFloat = 14
    static let lockedPadding: CGFloat = 20
    static let controlRadius: CGFloat = 8
    static let badgeSize: CGFloat = 32
    static let nativeFieldHeight: CGFloat = 24
    static let panelWidth: CGFloat = 620
    static let rowWidth: CGFloat = 600
    static let rowTitleSize: CGFloat = 13.5
    static let rowSubtitleSize: CGFloat = 11.5
    static let captionCompactSize: CGFloat = 11
    static let keycapSize: CGFloat = 10.5
    static let chipSize: CGFloat = 12
    static let badgeTintOpacity: Double = 0.14
}
