package com.borderprivacy.security

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Gavel
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Place
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

enum class SentinelTab(
    val route: String,
    val label: String,
    val hardwareGated: Boolean
) {
    Home("home", "Home", false),
    Scan("scan", "Scan", false),
    Travel("travel", "Travel", true),
    Review("review", "Review", true),
    Prepare("prepare", "Prepare", true),
    Lock("lock", "Lock", true),
    Rights("rights", "Rights", false),
    Settings("settings", "Settings", true)
}

@Composable
fun SentinelBottomNavigationBar(
    selectedTab: SentinelTab,
    onTabSelected: (SentinelTab) -> Unit
) {
    NavigationBar(
        containerColor = SentinelColors.Surface,
        tonalElevation = 0.dp
    ) {
        SentinelTab.entries.forEach { tab ->
            val selected = selectedTab == tab
            NavigationBarItem(
                selected = selected,
                onClick = { onTabSelected(tab) },
                alwaysShowLabel = false,
                icon = {
                    Icon(
                        imageVector = when (tab) {
                            SentinelTab.Home -> Icons.Default.Shield
                            SentinelTab.Scan -> Icons.Default.Radar
                            SentinelTab.Travel -> Icons.Default.Place
                            SentinelTab.Review -> Icons.Default.List
                            SentinelTab.Prepare -> Icons.Default.Build
                            SentinelTab.Lock -> Icons.Default.Lock
                            SentinelTab.Rights -> Icons.Default.Gavel
                            SentinelTab.Settings -> Icons.Default.Settings
                        },
                        contentDescription = tab.label
                    )
                },
                label = {
                    Text(
                        text = tab.label,
                        fontWeight = FontWeight.SemiBold
                    )
                },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = MaterialTheme.colorScheme.primary,
                    selectedTextColor = MaterialTheme.colorScheme.primary,
                    indicatorColor = SentinelColors.SurfaceVariant,
                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                )
            )
        }
    }
}
