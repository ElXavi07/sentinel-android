package com.borderprivacy.security.dashboard

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.borderprivacy.security.PanicProfileManager
import kotlinx.coroutines.launch

@Composable
fun DashboardScreen(
    panicProfileManager: PanicProfileManager,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var executing by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.Top,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Button(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 112.dp),
            enabled = !executing,
            colors = ButtonDefaults.buttonColors(
                containerColor = Color(0xFFB00020),
                contentColor = Color.White,
                disabledContainerColor = Color(0xFF5D101B),
                disabledContentColor = Color.White
            ),
            onClick = {
                executing = true
                scope.launch {
                    try {
                        panicProfileManager.executeFullLockdownAsync()
                    } finally {
                        executing = false
                    }
                }
            }
        ) {
            if (executing) {
                CircularProgressIndicator(color = Color.White)
            } else {
                Text(
                    text = "Activate Absolute Lockdown",
                    style = MaterialTheme.typography.titleLarge,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}
