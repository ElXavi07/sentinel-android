package com.borderprivacy.security

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.withTimeoutOrNull

@Composable
fun TacticalScreen(
    isLocked: Boolean,
    rootAvailable: Boolean = true,
    statusText: String,
    onMainActionClick: () -> Unit,
    bootloaderStateLabel: String,
    bootloaderSecure: Boolean,
    developerStatus: String,
    onAbsoluteLockdownClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val hapticFeedback = LocalHapticFeedback.current
    Box(
        modifier = modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .background(
                Brush.radialGradient(
                    colors = listOf(SentinelColors.Background, Color(0xFF0A1628))
                )
            )
            .padding(horizontal = 18.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (!rootAvailable) {
                SentinelCard(
                    title = "Root unavailable",
                    body = "Grant Magisk root to Sentinel Privacy.",
                    severity = SentinelSeverity.ERROR
                )
                Spacer(Modifier.height(16.dp))
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth(0.85f)
                    .aspectRatio(1f)
                    .shadow(elevation = 12.dp, shape = CircleShape)
                    .clip(CircleShape)
                    .background(
                        Brush.radialGradient(
                            colors = if (isLocked) {
                                listOf(Color(0xFFFF6B60), Color(0xFFE53935), Color(0xFF6D1111))
                            } else {
                                listOf(Color(0xFF7CFFB2), Color(0xFF00C853), Color(0xFF064D24))
                            }
                        )
                    )
                    .pointerInput(Unit) {
                        awaitEachGesture {
                            val down = awaitFirstDown()
                            val releasedBeforeHold = withTimeoutOrNull(2_000) {
                                waitForUpOrCancellation()
                            }
                            if (releasedBeforeHold != null) {
                                onMainActionClick()
                            } else {
                                hapticFeedback.performHapticFeedback(HapticFeedbackType.LongPress)
                                onAbsoluteLockdownClick()
                            }
                            down.consume()
                        }
                    },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = if (isLocked) "ARMED" else "DISARMED",
                    fontSize = 34.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.6.sp,
                    color = if (isLocked) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary,
                    textAlign = TextAlign.Center
                )
            }

            Spacer(Modifier.height(20.dp))
            SentinelStatusPill(text = if (isLocked) "ARMED" else "DISARMED")
            Spacer(Modifier.height(16.dp))

            SentinelCard(
                title = "Bootloader Verified State",
                body = bootloaderStateLabel,
                severity = if (bootloaderSecure) SentinelSeverity.SUCCESS else SentinelSeverity.WARNING,
                icon = if (bootloaderSecure) Icons.Filled.Lock else Icons.Filled.LockOpen
            )

            Spacer(Modifier.height(12.dp))

            SentinelCard(
                title = "Developer Options Hardener",
                body = developerStatus,
                severity = if (developerStatus.contains("hardened", ignoreCase = true)) {
                    SentinelSeverity.SUCCESS
                } else {
                    SentinelSeverity.WARNING
                }
            )

            Spacer(Modifier.height(16.dp))

            SentinelDestructiveButton(
                text = "Activate Absolute Lockdown",
                onClick = onAbsoluteLockdownClick,
                confirmationText = "Absolute Lockdown will destroy all Keystore keys, disable USB, revoke ADB, and force reboot to BFU state. This cannot be undone.",
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 8.dp)
            )
        }

        Text(
            text = statusText,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 8.dp),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}
