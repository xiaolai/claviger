import ClavigerCore
import CoreGraphics
import SpinaGenerated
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
        size: CGSize(width: 1200, height: 800),
        isCompactHorizontal: false,
        creases: []
    )
    #expect(wide == .wideTriple)

    let expanded = FoldableLayout.resolvePosture(
        size: CGSize(width: 1024, height: 768),
        isCompactHorizontal: false,
        creases: []
    )
    #expect(expanded == .bookDual)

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

@Test func spinaGeneratedParityMatchesShippedAdaptiveAndDefaults() {
    #expect(FoldableLayout.compactBreakpoint == CGFloat(SpinaAdaptive.tierSpec(for: .mediumFold).minWidthPt))
    #expect(FoldableLayout.wideTripleBreakpoint == CGFloat(SpinaAdaptive.tierSpec(for: .wide).minWidthPt))
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 599, height: 800), isCompactHorizontal: false, creases: []) == .compactCover)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 600, height: 800), isCompactHorizontal: false, creases: []) == .bookDual)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 839, height: 800), isCompactHorizontal: false, creases: []) == .bookDual)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 840, height: 800), isCompactHorizontal: false, creases: []) == .bookDual)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 1199, height: 800), isCompactHorizontal: false, creases: []) == .bookDual)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 1200, height: 800), isCompactHorizontal: false, creases: []) == .wideTriple)
    let verticalCrease = CreaseGeometry(axis: .vertical, bounds: CGRect(x: 270, y: 0, width: 0, height: 800))
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 360, height: 800), isCompactHorizontal: true, creases: [verticalCrease]) == .compactCover)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 540, height: 800), isCompactHorizontal: true, creases: [verticalCrease]) == .bookDual)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: 1200, height: 800), isCompactHorizontal: false, creases: [verticalCrease]) == .wideTriple)
    #expect(FoldableLayout.resolvePosture(size: CGSize(width: -10, height: 800), isCompactHorizontal: false, creases: []) == .compactCover)
    let opts = PasswordOptions()
    #expect(opts.length == SpinaDefaults.passwordDefaultLength)
    #expect(opts.symbols == SpinaDefaults.passwordIncludeSymbols)
    // Live C-ABI kernel resolution remains UNPROVISIONED until core/spina-kernel decouples from bitwarden/sdk-internal.
    #expect(SpinaKernelBridge.verifyAbiVersion(1))
    #expect(!SpinaKernelBridge.verifyAbiVersion(0))
    #expect(!SpinaKernelBridge.verifyAbiVersion(2))
    #expect(SpinaKernelBridge.symbols == [
        "spina_kernel_abi_version",
        "spina_kernel_open",
        "spina_kernel_dispatch",
        "spina_kernel_snapshot",
        "spina_kernel_poll_effects",
        "spina_kernel_close",
        "spina_buf_free",
    ])
}
