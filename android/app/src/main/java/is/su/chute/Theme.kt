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
    val active: Color,
    val dark: Boolean,
)

private val Day = Paper(
    paper = Color(0xFFEFE9DF),
    lift = Color(0xFFF7F3EC),
    block = Color(0xFFE5DDD0),
    hair = Color(0xFFE0D7C9),
    frame = Color(0xFFCDBFAB),
    ink = Color(0xFF2A2019),
    mid = Color(0xFF4D3F32),
    soft = Color(0xFF5B4D3E),
    accent = Color(0xFF9C3A1E),
    active = Color(0xFF2FA76E),
    dark = false,
)

private val Night = Paper(
    paper = Color(0xFF171411),
    lift = Color(0xFF24201C),
    block = Color(0xFF2E2924),
    hair = Color(0xFF38322B),
    frame = Color(0xFF564C41),
    ink = Color(0xFFEBE3D5),
    mid = Color(0xFFB0A390),
    soft = Color(0xFF9D9182),
    accent = Color(0xFFE08A62),
    active = Color(0xFF2FA76E),
    dark = true,
)

val LocalPaper = staticCompositionLocalOf { Day }

val Ink: Paper
    @Composable get() = LocalPaper.current

object Faces {
    val serif = FontFamily.Serif
    val sans = FontFamily.SansSerif
    val mono = FontFamily.Monospace
}

private fun paperColorScheme(p: Paper) = (if (p.dark) darkColorScheme() else lightColorScheme()).copy(
    primary = p.ink,
    onPrimary = p.paper,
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
    error = p.accent,
    onError = p.paper,
    inverseSurface = p.ink,
    inverseOnSurface = p.paper,
)

private val ChuteTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = Faces.serif,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        fontWeight = FontWeight.Normal,
    ),
    titleLarge = TextStyle(
        fontFamily = Faces.serif,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        fontWeight = FontWeight.Normal,
    ),
    titleMedium = TextStyle(
        fontFamily = Faces.sans,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Medium,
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
        lineHeight = 19.sp,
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
        letterSpacing = 0.6.sp,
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
