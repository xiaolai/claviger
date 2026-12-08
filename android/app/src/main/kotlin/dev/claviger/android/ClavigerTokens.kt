package dev.claviger.android

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Canonical Android design tokens matching macOS ClavigerMetrics and HarmonyOS ClavigerTokens.
 * Zero hand-rolled magic numbers inside views or composables.
 */
object ClavigerTokens {
    object Spacing {
        val xxs: Dp = 2.dp
        val xs: Dp = 4.dp
        val tight: Dp = 6.dp
        val sm: Dp = 8.dp
        val md: Dp = 12.dp
        val lg: Dp = 16.dp
        val xl: Dp = 24.dp
        val xxl: Dp = 32.dp
    }

    object Radius {
        val keycap: Dp = 5.dp
        val subtle: Dp = 6.dp
        val control: Dp = 8.dp
        val row: Dp = 14.dp
        val panel: Dp = 24.dp
        val pill: Dp = 999.dp
    }

    object Stroke {
        val hairline: Dp = 0.5.dp
        val totpRing: Dp = 2.dp
        val totpRingTabletop: Dp = 3.dp
    }

    object Row {
        val itemMinHeight: Dp = 52.dp
        val minTouchTarget: Dp = 48.dp
    }

    object Badge {
        val row: Dp = 34.dp
        val inspector: Dp = 44.dp
        val hero: Dp = 64.dp
        const val cornerRatio: Float = 0.24f
        const val brandGlyphRatio: Float = 0.58f
        const val brandBorderLightAlpha: Float = 0.10f
        const val brandBorderDarkAlpha: Float = 0.16f
        val brandDarkNeutralFill: Color = Color(0xFF2B303A)
        val brandDarkInk: Color = Color(0xFF111827)
        val palette: List<Color> = listOf(
            Color(0xFF2563EB), // blue
            Color(0xFF0D9488), // teal
            Color(0xFF7C3AED), // purple
            Color(0xFFEA580C), // orange
            Color(0xFFDB2777), // pink
            Color(0xFF4F46E5), // indigo
        )

        fun colorForKey(key: String): Color {
            val hash = key.fold(0) { acc, ch -> (acc * 31 + ch.code) }
            val index = ((hash % palette.size) + palette.size) % palette.size
            return palette[index]
        }

        fun colorFromHexRgb(hexRgb: Int): Color = Color(
            red = ((hexRgb ushr 16) and 0xFF) / 255f,
            green = ((hexRgb ushr 8) and 0xFF) / 255f,
            blue = (hexRgb and 0xFF) / 255f,
        )
    }

    object Icon {
        val indicator: Dp = 16.dp
        val action: Dp = 20.dp
        val spinner: Dp = 18.dp
        val spinnerStroke: Dp = 2.dp
    }

    object Card {
        val authMaxWidth: Dp = 460.dp
        val largeTypeCell: Dp = 48.dp
    }

    object Totp {
        val ringSize: Dp = 28.dp
        val ringSizeTabletop: Dp = 40.dp
        val digitsTabletopSp: TextUnit = 28.sp
        const val expiringThresholdSec: Int = 5
    }

    object Foldable {
        val creaseSafetyMargin: Dp = 12.dp
        val minVirtualCreaseGutter: Dp = 16.dp
        val thumbBarHeight: Dp = 56.dp
        const val compactMaxWidthDp: Int = 599
        const val mediumMinWidthDp: Int = 600
        const val expandedMinWidthDp: Int = 840
        const val largeMinWidthDp: Int = 1200
        const val extraLargeMinWidthDp: Int = 1600
    }

    object Columns {
        val sidebar: Dp = 220.dp
        val listIdeal: Dp = 320.dp
    }

    object Pin {
        val dotSize: Dp = 14.dp
        val dotSpacing: Dp = 12.dp
        val keypadButtonSize: Dp = 56.dp
        val keypadGap: Dp = 12.dp
        const val defaultLength: Int = 6
        const val maxAttempts: Int = 5
    }
}

@Immutable
data class ClavigerColors(
    val bgCanvas: Color,
    val bgSurface: Color,
    val bgSurfaceElevated: Color,
    val bgSidebar: Color,
    val bgChip: Color,
    val bgChipSelected: Color,
    val totpRingTrack: Color,
    val totpRingActive: Color,
    val totpRingExpiring: Color,
    val secretLetter: Color,
    val secretDigit: Color,
    val secretSymbol: Color,
    val strengthWeak: Color,
    val strengthFair: Color,
    val strengthGood: Color,
    val strengthStrong: Color,
)

val ClavigerLightColors = ClavigerColors(
    bgCanvas = Color(0xFFF6F7F9),
    bgSurface = Color(0xFFFFFFFF),
    bgSurfaceElevated = Color(0xFFF0F2F6),
    bgSidebar = Color(0xFFECEFF4),
    bgChip = Color(0xFFE7EAF0),
    bgChipSelected = Color(0xFF1F6FEB),
    totpRingTrack = Color(0xFFD8DEE9),
    totpRingActive = Color(0xFF1F6FEB),
    totpRingExpiring = Color(0xFFD97706),
    secretLetter = Color(0xFF111827),
    secretDigit = Color(0xFF1D4ED8),
    secretSymbol = Color(0xFFD97706),
    strengthWeak = Color(0xFFDC2626),
    strengthFair = Color(0xFFD97706),
    strengthGood = Color(0xFF2563EB),
    strengthStrong = Color(0xFF16A34A),
)

val ClavigerDarkColors = ClavigerColors(
    bgCanvas = Color(0xFF0E1116),
    bgSurface = Color(0xFF161B22),
    bgSurfaceElevated = Color(0xFF21262D),
    bgSidebar = Color(0xFF12161C),
    bgChip = Color(0xFF262C36),
    bgChipSelected = Color(0xFF58A6FF),
    totpRingTrack = Color(0xFF30363D),
    totpRingActive = Color(0xFF58A6FF),
    totpRingExpiring = Color(0xFFF59E0B),
    secretLetter = Color(0xFFF3F4F6),
    secretDigit = Color(0xFF60A5FA),
    secretSymbol = Color(0xFFF59E0B),
    strengthWeak = Color(0xFFF87171),
    strengthFair = Color(0xFFFBBF24),
    strengthGood = Color(0xFF60A5FA),
    strengthStrong = Color(0xFF4ADE80),
)

val LocalClavigerColors = staticCompositionLocalOf { ClavigerLightColors }

object ClavigerBrandColors {
    val navyTop = Color(0xFF143057)
    val navyBottom = Color(0xFF08172E)
    val ivoryTop = Color(0xFFFAF7F0)
    val ivoryBottom = Color(0xFFE3DED1)
}

@Composable
fun ClavigerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val clavigerColors = if (darkTheme) ClavigerDarkColors else ClavigerLightColors
    val materialScheme = if (darkTheme) {
        darkColorScheme(
            primary = clavigerColors.totpRingActive,
            background = clavigerColors.bgCanvas,
            surface = clavigerColors.bgSurface,
            surfaceVariant = clavigerColors.bgSurfaceElevated,
        )
    } else {
        lightColorScheme(
            primary = clavigerColors.totpRingActive,
            background = clavigerColors.bgCanvas,
            surface = clavigerColors.bgSurface,
            surfaceVariant = clavigerColors.bgSurfaceElevated,
        )
    }
    CompositionLocalProvider(LocalClavigerColors provides clavigerColors) {
        MaterialTheme(
            colorScheme = materialScheme,
            content = content,
        )
    }
}
