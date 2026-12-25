import CoreGraphics
import Foundation
import SpinaGenerated
#if canImport(UIKit)
import UIKit
#endif

public enum FoldPosture: String, Equatable, Sendable, CaseIterable {
    case compactCover
    case bookDual
    case tabletopFlex
    case wideTriple
}

public struct CreaseGeometry: Equatable, Sendable {
    public enum Axis: String, Equatable, Sendable {
        case vertical
        case horizontal
    }

    public let axis: Axis
    public let bounds: CGRect

    public init(axis: Axis, bounds: CGRect) {
        self.axis = axis
        self.bounds = bounds
    }
}

public protocol CreaseGeometryProviding: Sendable {
    func currentCreases(in size: CGSize) -> [CreaseGeometry]
    #if canImport(UIKit)
    func currentCreases(in windowScene: UIWindowScene?, size: CGSize) -> [CreaseGeometry]
    #endif
}

public extension CreaseGeometryProviding {
    #if canImport(UIKit)
    func currentCreases(in windowScene: UIWindowScene?, size: CGSize) -> [CreaseGeometry] {
        currentCreases(in: size)
    }
    #endif
}

public struct DefaultCreaseGeometryProvider: CreaseGeometryProviding {
    public init() {}

    public func currentCreases(in size: CGSize) -> [CreaseGeometry] {
        []
    }
}

public struct BookSplitMetrics: Equatable, Sendable {
    public let leftPaneWidth: CGFloat
    public let effectiveGutter: CGFloat
    public let rightPaneWidth: CGFloat

    public init(leftPaneWidth: CGFloat, effectiveGutter: CGFloat, rightPaneWidth: CGFloat) {
        self.leftPaneWidth = leftPaneWidth
        self.effectiveGutter = effectiveGutter
        self.rightPaneWidth = rightPaneWidth
    }
}

public struct TabletopSplitMetrics: Equatable, Sendable {
    public let topPaneHeight: CGFloat
    public let creaseSafeZoneHeight: CGFloat
    public let bottomPaneHeight: CGFloat

    public init(topPaneHeight: CGFloat, creaseSafeZoneHeight: CGFloat, bottomPaneHeight: CGFloat) {
        self.topPaneHeight = topPaneHeight
        self.creaseSafeZoneHeight = creaseSafeZoneHeight
        self.bottomPaneHeight = bottomPaneHeight
    }
}

public enum FoldableLayout {
    public static let creaseSafetyMargin: CGFloat = 12
    public static let minVirtualCreaseGutter: CGFloat = 16
    public static let thumbBarHeight: CGFloat = 56
    public static let compactBreakpoint: CGFloat = CGFloat(SpinaAdaptive.tierSpec(for: .mediumFold).minWidthPt)
    public static let wideTripleBreakpoint: CGFloat = CGFloat(SpinaAdaptive.tierSpec(for: .wide).minWidthPt)
    public static let bookLeftMinWidth: CGFloat = 260
    public static let bookRightMinWidth: CGFloat = 300
    public static let actionTileMinHeight: CGFloat = 52
    public static let totpRingSize: CGFloat = 24
    public static let totpTabletopRingSize: CGFloat = 40
    public static let totpRingStroke: CGFloat = 2
    public static let totpTabletopRingStroke: CGFloat = 3
    public static let totpExpiringThresholdSec: Int = 5
    public static let revealAutoHideSeconds: Int = 30
    public static let lockOnFoldPreferenceKey = "pref.lockOnFold"

    public static func resolvePosture(
        size: CGSize,
        isCompactHorizontal: Bool,
        creases: [CreaseGeometry],
        deskDisplayRequested: Bool = false
    ) -> FoldPosture {
        let spinaPosture: SpinaPosture
        if deskDisplayRequested || creases.contains(where: { $0.axis == .horizontal }) {
            spinaPosture = .tabletop
        } else if creases.contains(where: { $0.axis == .vertical }) {
            spinaPosture = .book
        } else {
            spinaPosture = .flat
        }
        let layout = SpinaAdaptive.classify(
            widthPt: size.width,
            heightPt: size.height,
            posture: spinaPosture
        )
        if layout.posture == .tabletop {
            return .tabletopFlex
        }
        if layout.sizeClass >= .wide && !isCompactHorizontal {
            return .wideTriple
        }
        if layout.posture == .book && layout.sizeClass >= .compact {
            return .bookDual
        }
        if isCompactHorizontal || layout.sizeClass <= .compact {
            return .compactCover
        }
        return .bookDual
    }

    public static func bookSplitMetrics(
        containerWidth: CGFloat,
        verticalCrease: CreaseGeometry?
    ) -> BookSplitMetrics {
        if let hinge = verticalCrease, hinge.axis == .vertical {
            let effectiveGutter = max(hinge.bounds.width, minVirtualCreaseGutter) + 2 * creaseSafetyMargin
            let leftWidth = max(bookLeftMinWidth, hinge.bounds.midX - effectiveGutter / 2)
            let rightWidth = max(bookRightMinWidth, containerWidth - (hinge.bounds.midX + effectiveGutter / 2))
            return BookSplitMetrics(
                leftPaneWidth: leftWidth,
                effectiveGutter: effectiveGutter,
                rightPaneWidth: rightWidth
            )
        }
        let effectiveGutter = minVirtualCreaseGutter
        let leftWidth = max(bookLeftMinWidth, (containerWidth - effectiveGutter) / 2)
        let rightWidth = max(bookRightMinWidth, containerWidth - leftWidth - effectiveGutter)
        return BookSplitMetrics(
            leftPaneWidth: leftWidth,
            effectiveGutter: effectiveGutter,
            rightPaneWidth: rightWidth
        )
    }

    public static func tabletopSplitMetrics(
        containerHeight: CGFloat,
        horizontalCrease: CreaseGeometry?
    ) -> TabletopSplitMetrics {
        if let hinge = horizontalCrease, hinge.axis == .horizontal {
            let safeZone = max(hinge.bounds.height, minVirtualCreaseGutter) + 2 * creaseSafetyMargin
            let top = max(0, hinge.bounds.midY - safeZone / 2)
            let bottom = max(0, containerHeight - (hinge.bounds.midY + safeZone / 2))
            return TabletopSplitMetrics(
                topPaneHeight: top,
                creaseSafeZoneHeight: safeZone,
                bottomPaneHeight: bottom
            )
        }
        let safeZone = minVirtualCreaseGutter + 2 * creaseSafetyMargin
        let half = max(0, (containerHeight - safeZone) / 2)
        return TabletopSplitMetrics(
            topPaneHeight: half,
            creaseSafeZoneHeight: safeZone,
            bottomPaneHeight: half
        )
    }

    /// Triggers lock ONLY on a closing transition from an expanded posture to compactCover when lockOnFold is enabled.
    public static func shouldLockOnPostureChange(
        previous: FoldPosture?,
        current: FoldPosture,
        lockOnFold: Bool
    ) -> Bool {
        guard lockOnFold, let previous else { return false }
        return previous != .compactCover && current == .compactCover
    }

    /// Always auto-masks revealed secrets when collapsing from an expanded posture to compactCover.
    public static func shouldMaskSecretsOnPostureChange(
        previous: FoldPosture?,
        current: FoldPosture
    ) -> Bool {
        guard let previous else { return false }
        return previous != .compactCover && current == .compactCover
    }
}
