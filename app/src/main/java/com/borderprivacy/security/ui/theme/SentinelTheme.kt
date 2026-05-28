package com.borderprivacy.security

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object SentinelColors {
    val Background = Color(0xFF0F172A)
    val Surface = Color(0xFF1E293B)
    val SurfaceVariant = Color(0xFF334155)
    val Primary = Color(0xFF22C55E)
    val PrimaryVariant = Color(0xFF16A34A)
    val Destructive = Color(0xFFDC2626)
    val DestructiveVariant = Color(0xFF991B1B)
    val OnBackground = Color(0xFFE2E8F0)
    val OnSurface = Color(0xFFCBD5E1)
    val OnSurfaceVariant = Color(0xFF94A3B8)
    val Warning = Color(0xFFF59E0B)
    val NavyPrimary = Color(0xFF1E3A5F)
    val Outline = Color(0xFF475569)
}

val SentinelTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 32.sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        color = SentinelColors.OnSurfaceVariant
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp
    )
)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = SentinelColors.Primary,
            onPrimary = SentinelColors.Background,
            secondary = SentinelColors.NavyPrimary,
            tertiary = SentinelColors.Warning,
            error = SentinelColors.Destructive,
            onError = Color.White,
            background = SentinelColors.Background,
            onBackground = SentinelColors.OnBackground,
            surface = SentinelColors.Surface,
            onSurface = SentinelColors.OnSurface,
            surfaceVariant = SentinelColors.SurfaceVariant,
            onSurfaceVariant = SentinelColors.OnSurfaceVariant,
            outline = SentinelColors.Outline
        ),
        typography = SentinelTypography,
        content = content
    )
}
