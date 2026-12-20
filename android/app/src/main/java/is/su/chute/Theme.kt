package `is`.su.chute

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat

@Immutable
data class Paper(
    val paper: Color,
    val lift: Color,
    val block: Color,
    val hair: Color,
    val frame: Color,
    val ink: Color,
    val mid: Color,
    val soft: Color,
    val accent: Color,
    val accentSoft: Color,
    val active: Color,
    val danger: Color,
    val dark: Boolean,
)

// Unified Chute "Obsidian & Paper + Warm Copper" design system (matches Desktop, Web, Extension)
private val Day = Paper(
    paper = Color(0xFFF6F6F4),
    lift = Color(0xFFFFFFFF),
    block = Color(0xFFEFEFEA),
    hair = Color(0xFFE4E3DD),
    frame = Color(0xFFD1D0C8),
    ink = Color(0xFF141517),
    mid = Color(0xFF525660),
    soft = Color(0xFF7F8490),
    accent = Color(0xFFB8612C),
    accentSoft = Color(0x1AB8612C),
    active = Color(0xFF0D9468),
    danger = Color(0xFFDC2626),
    dark = false,
)

private val Night = Paper(
    paper = Color(0xFF0B0C0E),
    lift = Color(0xFF131518),
    block = Color(0xFF1B1E23),
    hair = Color(0xFF23262D),
    frame = Color(0xFF323741),
    ink = Color(0xFFF3F4F6),
    mid = Color(0xFFA1A7B3),
    soft = Color(0xFF6E7582),
    accent = Color(0xFFD6824B),
    accentSoft = Color(0x24D6824B),
    active = Color(0xFF34D399),
    danger = Color(0xFFF87171),
    dark = true,
)

val LocalPaper = staticCompositionLocalOf { Day }

val Ink: Paper
    @Composable get() = LocalPaper.current

object Faces {
    // Sleek modern sans across all headings (matches Tern / Dropbox / Chute Desktop & Web)
    val serif = FontFamily.SansSerif
    val sans = FontFamily.SansSerif
    val mono = FontFamily.Monospace
}

private fun paperColorScheme(p: Paper) = (if (p.dark) darkColorScheme() else lightColorScheme()).copy(
    primary = p.accent,
    onPrimary = if (p.dark) p.paper else Color.White,
    secondary = p.mid,
    onSecondary = p.paper,
    background = p.paper,
    onBackground = p.ink,
    surface = p.paper,
    onSurface = p.ink,
    surfaceVariant = p.lift,
    onSurfaceVariant = p.mid,
    surfaceContainerLowest = p.paper,
    surfaceContainerLow = p.lift,
    surfaceContainer = p.lift,
    surfaceContainerHigh = p.lift,
    surfaceContainerHighest = p.block,
    outline = p.frame,
    outlineVariant = p.hair,
    error = p.danger,
    onError = Color.White,
    inverseSurface = p.ink,
    inverseOnSurface = p.paper,
)

private val ChuteTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.5).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 19.sp,
        lineHeight = 25.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.3).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.15).sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 15.sp,
        lineHeight = 21.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodyMedium = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodySmall = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.Normal,
    ),
    labelMedium = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.4.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = Faces.mono,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        fontWeight = FontWeight.Medium,
    ),
)

@Composable
fun ChuteTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val paper = if (dark) Night else Day
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val activity = view.context as? Activity
            if (activity != null) {
                WindowCompat.getInsetsController(activity.window, view).apply {
                    isAppearanceLightStatusBars = !dark
                    isAppearanceLightNavigationBars = !dark
                }
            }
        }
    }
    CompositionLocalProvider(LocalPaper provides paper) {
        MaterialTheme(
            colorScheme = paperColorScheme(paper),
            typography = ChuteTypography,
            content = content,
        )
    }
}
