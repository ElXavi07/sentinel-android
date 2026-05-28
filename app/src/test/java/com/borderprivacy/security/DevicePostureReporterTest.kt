package com.borderprivacy.security

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class DevicePostureReporterTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()

    @Test
    fun rightsNotesRemainStableForCustodyExports() {
        val reporter = DevicePostureReporter(context)

        val notes = reporter.rightsNotes()

        assertEquals(5, notes.length())
        assertTrue(notes.getString(0).startsWith("Fourth Amendment"))
        assertTrue(notes.getString(4).contains("USB/computer attachment"))
    }
}
