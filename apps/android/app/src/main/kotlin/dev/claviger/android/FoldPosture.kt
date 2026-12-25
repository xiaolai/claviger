package dev.claviger.android

import com.spina.claviger.generated.SpinaAdaptive
import com.spina.claviger.generated.SpinaPosture
import com.spina.claviger.generated.SpinaSizeClass

/**
 * Four canonical Claviger mobile postures derived strictly from WindowSizeClass
 * and standardized Jetpack WindowManager / Material 3 Adaptive Posture telemetry.
 * Zero OEM or Build.MANUFACTURER branching.
 */
enum class FoldPosture {
    CompactCover,
    BookDual,
    TabletopFlex,
    WideTriple,
}

/**
 * Edge-triggered security action emitted when the device posture transitions.
 */
enum class FoldTransitionAction {
    KeepState,
    AutoMaskSecrets,
    LockVault,
}

/**
 * Resolves the canonical FoldPosture from widthDp, Material 3 Adaptive isTabletop,
 * and whether a vertical separating hinge is present.
 */
fun resolveFoldPosture(
    widthDp: Int,
    isTabletop: Boolean,
    hasVerticalSeparatingHinge: Boolean,
): FoldPosture {
    val spinaPosture = when {
        isTabletop -> SpinaPosture.TABLETOP
        hasVerticalSeparatingHinge -> SpinaPosture.BOOK
        else -> SpinaPosture.FLAT
    }
    val layout = SpinaAdaptive.classify(
        widthDp = widthDp.toDouble(),
        heightDp = SpinaAdaptive.COMPACT_HEIGHT_MAX_DP,
        posture = spinaPosture,
    )
    if (layout.posture == SpinaPosture.TABLETOP) return FoldPosture.TabletopFlex
    if (layout.sizeClass == SpinaSizeClass.COVER) return FoldPosture.CompactCover
    if (layout.sizeClass >= SpinaSizeClass.WIDE) return FoldPosture.WideTriple
    if (layout.posture == SpinaPosture.BOOK) return FoldPosture.BookDual
    if (layout.sizeClass >= SpinaSizeClass.MEDIUM_FOLD) return FoldPosture.BookDual
    return FoldPosture.CompactCover
}

/**
 * Edge-triggered Fold-to-Lock state machine.
 *
 * - Locks ONLY on a closing transition: {BookDual, TabletopFlex, WideTriple} -> CompactCover
 *   when lockOnFold == true.
 * - Auto-masks revealed secrets on a closing transition when lockOnFold == false.
 * - NEVER locks on unfold (CompactCover -> BookDual/WideTriple), BookDual <-> TabletopFlex,
 *   BookDual <-> WideTriple, or rotation.
 */
class FoldToLockStateMachine(
    initialPosture: FoldPosture? = null,
    var lockOnFold: Boolean = true,
) {
    var previousPosture: FoldPosture? = initialPosture
        private set

    fun onPostureChanged(newPosture: FoldPosture): FoldTransitionAction {
        val prev = previousPosture
        previousPosture = newPosture
        if (prev == null || prev == newPosture) {
            return FoldTransitionAction.KeepState
        }
        val wasExpanded = prev == FoldPosture.BookDual ||
            prev == FoldPosture.TabletopFlex ||
            prev == FoldPosture.WideTriple
        val collapsedToCover = wasExpanded && newPosture == FoldPosture.CompactCover
        if (!collapsedToCover) {
            return FoldTransitionAction.KeepState
        }
        return if (lockOnFold) {
            FoldTransitionAction.LockVault
        } else {
            FoldTransitionAction.AutoMaskSecrets
        }
    }
}

/**
 * Crease-safe vertical split geometry for Tabletop / Flex mode.
 * Guarantees neither the top display stage nor the bottom control deck intersects
 * [creaseTopDp - safetyMarginDp, creaseBottomDp + safetyMarginDp].
 */
data class TabletopSplitMetrics(
    val topPaneHeightDp: Float,
    val creaseSafeBandHeightDp: Float,
    val bottomPaneTopDp: Float,
    val bottomPaneHeightDp: Float,
)

fun computeTabletopSplitMetrics(
    containerHeightDp: Float,
    creaseTopDp: Float,
    creaseBottomDp: Float,
    safetyMarginDp: Float = ClavigerTokens.Foldable.creaseSafetyMargin.value,
): TabletopSplitMetrics {
    val safeTop = (creaseTopDp - safetyMarginDp).coerceIn(0f, containerHeightDp)
    val safeBottom = (creaseBottomDp + safetyMarginDp).coerceIn(safeTop, containerHeightDp)
    val bottomHeight = (containerHeightDp - safeBottom).coerceAtLeast(0f)
    return TabletopSplitMetrics(
        topPaneHeightDp = safeTop,
        creaseSafeBandHeightDp = (safeBottom - safeTop).coerceAtLeast(0f),
        bottomPaneTopDp = safeBottom,
        bottomPaneHeightDp = bottomHeight,
    )
}
