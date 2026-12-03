package ai.bughunter.mobile

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Rule
import java.security.KeyStore
import org.junit.Test

class MainActivitySmokeTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun dashboardLoadsAndKeepsAssessmentDisabledWithoutConnection() {
        composeRule.onNodeWithText("LOCAL ENGINE").assertIsDisplayed()
        composeRule.onNodeWithText("Termux API token").assertIsDisplayed()
        composeRule.onNodeWithText("Connect / Refresh").assertIsDisplayed()

        composeRule.onNodeWithText("Start Full Local Assessment")
            .performScrollTo()
            .assertIsNotEnabled()
    }

    @Test
    fun reportsTabIsReachable() {
        composeRule.onNodeWithText("Reports").performClick()
        composeRule.onNodeWithText("REPORTS & EXPORTS").assertIsDisplayed()
    }

    @Test
    fun tokenVaultEncryptsRoundTripsAndClearsToken() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        TokenVault.clear(context)
        val token = "test-token-that-must-not-be-stored-in-plaintext"

        TokenVault.save(context, token)

        assertEquals(token, TokenVault.load(context))
        val ciphertext = context.getSharedPreferences("bughunter_secure_connection", 0)
            .getString("token_ciphertext", null)
        assertNotNull(ciphertext)
        assertNotEquals(token, ciphertext)

        TokenVault.clear(context)
        assertNull(TokenVault.load(context))
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertEquals(false, keyStore.containsAlias("bughunter_termux_api_aes_gcm_v1"))
    }
    @Test
    fun termuxBootSetupIsVisibleInSettings() {
        composeRule.onNodeWithText("Settings").performClick()
        composeRule.onNodeWithText("CONNECTION SECURITY").assertIsDisplayed()
        composeRule.onNodeWithText("Enable Termux:Boot startup").assertIsDisplayed()
        composeRule.onNodeWithText("SAFETY CONTROLS").assertIsDisplayed()
    }

    @Test
    fun selectedNavigationTabSurvivesActivityRecreation() {
        composeRule.onNodeWithText("Programs").performClick()
        composeRule.onNodeWithText("BOUNTY OPPORTUNITIES").assertIsDisplayed()

        // Android recreates the activity during configuration changes such as
        // tablet rotation. The selected section must not silently reset.
        composeRule.activityRule.scenario.recreate()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("BugHunter AI · Programs").assertIsDisplayed()
        composeRule.onNodeWithText("BOUNTY OPPORTUNITIES").assertIsDisplayed()
    }

}
