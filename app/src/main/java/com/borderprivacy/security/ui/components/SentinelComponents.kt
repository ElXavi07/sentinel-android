package com.borderprivacy.security

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp

enum class SentinelSeverity {
    NORMAL,
    WARNING,
    ERROR,
    SUCCESS
}

@Composable
fun ScreenHeader(title: String, subtitle: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = title,
            style = MaterialTheme.typography.headlineMedium,
            color = SentinelColors.OnBackground,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodyMedium,
            color = SentinelColors.OnSurfaceVariant,
            modifier = Modifier.padding(top = 4.dp)
        )
    }
}

@Composable
fun SentinelCard(
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    severity: SentinelSeverity = SentinelSeverity.NORMAL,
    icon: ImageVector? = null,
    bodyColor: Color = SentinelColors.OnSurfaceVariant,
    content: (@Composable ColumnScope.() -> Unit)? = null
) {
    val accent = when (severity) {
        SentinelSeverity.NORMAL -> SentinelColors.Outline
        SentinelSeverity.WARNING -> SentinelColors.Warning
        SentinelSeverity.ERROR -> SentinelColors.Destructive
        SentinelSeverity.SUCCESS -> SentinelColors.Primary
    }
    Card(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = SentinelColors.Surface),
        border = BorderStroke(1.dp, SentinelColors.Outline),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Row(Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .heightIn(min = 72.dp)
                    .background(accent)
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (icon != null) {
                        androidx.compose.material3.Icon(
                            imageVector = icon,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier
                                .padding(end = 8.dp)
                                .size(20.dp)
                        )
                    }
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium,
                        color = SentinelColors.OnBackground,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                if (body.isNotBlank()) {
                    Text(
                        text = body,
                        style = MaterialTheme.typography.bodySmall,
                        color = bodyColor,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                content?.invoke(this)
            }
        }
    }
}

@Composable
fun SolidFeatureCard(
    title: String,
    body: String,
    bodyColor: Color = SentinelColors.OnSurfaceVariant
) {
    SentinelCard(title = title, body = body, bodyColor = bodyColor)
}

@Composable
fun SentinelButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    loading: Boolean = false
) {
    Button(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp),
        enabled = enabled && !loading,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = SentinelColors.Primary,
            contentColor = SentinelColors.Background,
            disabledContainerColor = SentinelColors.Primary.copy(alpha = 0.38f),
            disabledContentColor = SentinelColors.Background.copy(alpha = 0.58f)
        ),
        contentPadding = PaddingValues(horizontal = 16.dp)
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier
                    .padding(end = 10.dp)
                    .size(18.dp),
                strokeWidth = 2.dp,
                color = SentinelColors.Background
            )
        }
        Text(text = text, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun SentinelDestructiveButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    confirmationText: String? = null,
    requiredPhrase: String? = null
) {
    var confirming by remember { mutableStateOf(false) }
    var phrase by remember { mutableStateOf("") }
    Button(
        onClick = {
            if (confirmationText == null) onClick() else confirming = true
        },
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp),
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = SentinelColors.Destructive,
            contentColor = Color.White,
            disabledContainerColor = SentinelColors.Destructive.copy(alpha = 0.38f)
        )
    ) {
        Text(text = text, fontWeight = FontWeight.Bold)
    }
    if (confirming && confirmationText != null) {
        AlertDialog(
            onDismissRequest = {
                confirming = false
                phrase = ""
            },
            title = { Text(text) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(confirmationText)
                    if (requiredPhrase != null) {
                        OutlinedTextField(
                            value = phrase,
                            onValueChange = { phrase = it.take(requiredPhrase.length) },
                            label = { Text("Type $requiredPhrase to confirm") },
                            singleLine = true
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirming = false
                        phrase = ""
                        onClick()
                    },
                    enabled = requiredPhrase == null || phrase == requiredPhrase
                ) {
                    Text("Confirm", color = SentinelColors.Destructive, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        confirming = false
                        phrase = ""
                    }
                ) {
                    Text("Cancel")
                }
            },
            containerColor = SentinelColors.Surface,
            textContentColor = SentinelColors.OnSurface,
            titleContentColor = SentinelColors.OnBackground
        )
    }
}

@Composable
fun SentinelTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    minLines: Int = 1,
    isError: Boolean = false,
    helperText: String? = null,
    trailingStatus: String? = null,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    visualTransformation: VisualTransformation = VisualTransformation.None
) {
    Column(modifier = modifier.fillMaxWidth()) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp),
            label = { Text(label) },
            singleLine = singleLine,
            minLines = minLines,
            isError = isError,
            keyboardOptions = keyboardOptions,
            visualTransformation = visualTransformation,
            trailingIcon = trailingStatus?.let { status ->
                { SentinelStatusPill(text = status) }
            },
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = SentinelColors.Surface,
                unfocusedContainerColor = SentinelColors.Surface,
                disabledContainerColor = SentinelColors.SurfaceVariant,
                focusedBorderColor = SentinelColors.Primary,
                unfocusedBorderColor = SentinelColors.Outline,
                errorBorderColor = SentinelColors.Destructive,
                focusedLabelColor = SentinelColors.Primary,
                unfocusedLabelColor = SentinelColors.OnSurfaceVariant,
                focusedTextColor = SentinelColors.OnBackground,
                unfocusedTextColor = SentinelColors.OnBackground,
                cursorColor = SentinelColors.Primary
            )
        )
        if (!helperText.isNullOrBlank()) {
            Text(
                text = helperText,
                style = MaterialTheme.typography.bodySmall,
                color = if (isError) SentinelColors.Destructive else SentinelColors.OnSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp, start = 4.dp)
            )
        }
    }
}

@Composable
fun SentinelStatusPill(text: String, modifier: Modifier = Modifier) {
    val normalized = text.lowercase()
    val color = when {
        "error" in normalized || "off" in normalized || "armed" in normalized -> SentinelColors.Destructive
        "not set" in normalized || "warning" in normalized || "pending" in normalized -> SentinelColors.Warning
        "configured" in normalized || "ready" in normalized || "success" in normalized ||
            "active" in normalized || "set" in normalized || "disarmed" in normalized -> SentinelColors.Primary
        else -> SentinelColors.Outline
    }
    Surface(
        modifier = modifier.heightIn(min = 24.dp),
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.18f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f))
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
fun LoadingOverlay(visible: Boolean, modifier: Modifier = Modifier) {
    if (!visible) return
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(Color.Black.copy(alpha = 0.40f)),
        contentAlignment = Alignment.Center
    ) {
        CircularProgressIndicator(color = SentinelColors.Primary)
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0F172A)
@Composable
private fun SentinelComponentsPreview() {
    SentinelTheme {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ScreenHeader("Sentinel", "Security controls ready.")
            SentinelCard("Vault Locked", "Authenticate to unlock.", severity = SentinelSeverity.WARNING)
            SentinelButton("Continue", onClick = {})
            SentinelStatusPill("configured")
        }
    }
}
