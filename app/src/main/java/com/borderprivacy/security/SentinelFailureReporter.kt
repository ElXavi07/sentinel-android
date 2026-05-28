package com.borderprivacy.security

import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow

object SentinelFailureReporter {
    private val mutableFailures = MutableSharedFlow<String>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    val failures: SharedFlow<String> = mutableFailures

    @JvmStatic
    fun report(message: String) {
        mutableFailures.tryEmit(message)
    }
}
