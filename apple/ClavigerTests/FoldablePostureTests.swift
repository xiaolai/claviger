import ClavigerCore
import CoreGraphics
import Testing

@Test func foldablePostureResolvesAllFourPostures() {
    let compact = FoldableLayout.resolvePosture(
        size: CGSize(width: 390, height: 844),
        isCompactHorizontal: true,
        creases: []
    )
    #expect(compact == .compactCover)

    let book = FoldableLayout.resolvePosture(
        size: CGSize(width: 720, height: 844),
        isCompactHorizontal: false,
        creases: []
    )
    #expect(book == .bookDual)

    let wide = FoldableLayout.resolvePosture(
        size: CGSize(width: 1024, height: 768),
        isCompactHorizontal: false,
        creases: []
    )
    #expect(wide == .wideTriple)

    let horizontalCrease = CreaseGeometry(axis: .horizontal, bounds: CGRect(x: 0, y: 400, width: 720, height: 0))
    let tabletop = FoldableLayout.resolvePosture(
        size: CGSize(width: 720, height: 800),
        isCompactHorizontal: false,
        creases: [horizontalCrease]
    )
    #expect(tabletop == .tabletopFlex)

    let deskOverride = FoldableLayout.resolvePosture(
        size: CGSize(width: 720, height: 800),
        isCompactHorizontal: false,
        creases: [],
        deskDisplayRequested: true
    )
    #expect(deskOverride == .tabletopFlex)
}

@Test func foldableBookSplitMetricsRespectVerticalCreaseAndVirtualGutter() {
    let oledHinge = CreaseGeometry(axis: .vertical, bounds: CGRect(x: 360, y: 0, width: 0, height: 800))
    let withHinge = FoldableLayout.bookSplitMetrics(containerWidth: 720, verticalCrease: oledHinge)
    #expect(withHinge.effectiveGutter == 40)
    #expect(withHinge.leftPaneWidth == 340)
    #expect(withHinge.rightPaneWidth == 340)

    let noHinge = FoldableLayout.bookSplitMetrics(containerWidth: 720, verticalCrease: nil)
    #expect(noHinge.effectiveGutter == FoldableLayout.minVirtualCreaseGutter)
    #expect(noHinge.leftPaneWidth == 352)
    #expect(noHinge.rightPaneWidth == 352)
}

@Test func foldableTabletopSplitMetricsEnforceCreaseSafeZone() {
    let hinge = CreaseGeometry(axis: .horizontal, bounds: CGRect(x: 0, y: 400, width: 720, height: 10))
    let metrics = FoldableLayout.tabletopSplitMetrics(containerHeight: 800, horizontalCrease: hinge)
    #expect(metrics.creaseSafeZoneHeight == 40)
    #expect(metrics.topPaneHeight == 385)
    #expect(metrics.bottomPaneHeight == 375)
}

@Test func foldableLockOnFoldAndSecretMaskEdgeTransitions() {
    // Closing transitions lock when lockOnFold is ON
    #expect(FoldableLayout.shouldLockOnPostureChange(previous: .bookDual, current: .compactCover, lockOnFold: true))
    #expect(FoldableLayout.shouldLockOnPostureChange(previous: .tabletopFlex, current: .compactCover, lockOnFold: true))
    #expect(FoldableLayout.shouldLockOnPostureChange(previous: .wideTriple, current: .compactCover, lockOnFold: true))

    // Closing transitions do NOT lock when lockOnFold is OFF
    #expect(!FoldableLayout.shouldLockOnPostureChange(previous: .bookDual, current: .compactCover, lockOnFold: false))

    // Unfolding or switching between expanded postures NEVER locks
    #expect(!FoldableLayout.shouldLockOnPostureChange(previous: .compactCover, current: .bookDual, lockOnFold: true))
    #expect(!FoldableLayout.shouldLockOnPostureChange(previous: .bookDual, current: .tabletopFlex, lockOnFold: true))
    #expect(!FoldableLayout.shouldLockOnPostureChange(previous: .bookDual, current: .wideTriple, lockOnFold: true))

    // Auto-masking secrets ALWAYS triggers on shrink to compactCover, never on unfold
    #expect(FoldableLayout.shouldMaskSecretsOnPostureChange(previous: .bookDual, current: .compactCover))
    #expect(!FoldableLayout.shouldMaskSecretsOnPostureChange(previous: .compactCover, current: .bookDual))
}
