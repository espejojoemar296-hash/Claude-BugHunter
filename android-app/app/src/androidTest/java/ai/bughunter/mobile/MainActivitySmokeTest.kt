package ai.bughunter.mobile

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import org.junit.Rule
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
}
