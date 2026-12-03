package ai.bughunter.mobile

import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { BugHunterScreen() }
    }
}

private data class Opportunity(
    val name: String, val platform: String, val handle: String,
    val reward: String, val url: String, val score: Int, val details: String
)
private data class LedgerLine(val label: String, val value: String)
private data class LedgerTransaction(
    val kind: String, val amount: String, val currency: String,
    val note: String, val program: String, val createdAt: String
)
private data class WorkspaceFile(val path: String, val size: Int)
private data class AuditFinding(
    val file: String, val line: Int, val category: String, val risk: Int,
    val priority: String, val confidence: String, val function: String, val trace: String
)
private data class LocalAssessmentFinding(
    val path: String, val line: Int, val category: String, val priority: String,
    val risk: Int, val status: String, val snippet: String, val guidance: String, val trace: String,
    val verificationStatus: String, val verificationNote: String
)
private data class ApprovedTarget(val file: String, val target: String, val scopeFile: String, val scopePreview: String, val authorizationStatus: String)
private data class AssessmentHistoryItem(
    val id: String, val status: String, val phase: String,
    val createdAt: Long, val finishedAt: Long, val report: String,
    val stopReason: String, val error: String
)


private fun parseLocalAssessmentFindings(job: JSONObject): List<LocalAssessmentFinding> {
    val array = job.optJSONArray("findings") ?: return emptyList()
    val result = mutableListOf<LocalAssessmentFinding>()
    for (i in 0 until minOf(array.length(), 1000)) {
        val item = array.optJSONObject(i) ?: continue
        result.add(LocalAssessmentFinding(
            item.optString("path"), item.optInt("line"), item.optString("category"),
            item.optString("priority", "UNRANKED"), item.optInt("risk_score"),
            item.optString("status", "CANDIDATE_NOT_CONFIRMED"),
            item.optString("snippet"), item.optString("guidance"), item.optString("trace"),
            item.optString("verification_status", "UNVERIFIED"), item.optString("verification_note")
        ))
    }
    return result
}

private fun parseAssessmentHistory(payload: String): List<AssessmentHistoryItem> {
    val array = JSONObject(payload).optJSONArray("assessments") ?: return emptyList()
    val result = mutableListOf<AssessmentHistoryItem>()
    for (i in 0 until minOf(array.length(), 50)) {
        val item = array.optJSONObject(i) ?: continue
        result.add(AssessmentHistoryItem(
            item.optString("id"), item.optString("status"), item.optString("phase"),
            item.optLong("created_at"), item.optLong("finished_at"),
            item.optString("report"), item.optString("stop_reason"), item.optString("error")
        ))
    }
    return result
}

private fun formatOpportunityDetails(item: JSONObject): String {
    val details = item.optJSONObject("details") ?: return "Published scope details are not available in the local cache. In BugHunterAI, use Discover / refresh and reopen this program. Do not test until current scope is loaded and authorization is confirmed."
    val sections = listOf(
        "IN SCOPE" to "in_scope",
        "OUT OF SCOPE" to "out_of_scope",
        "NEEDS MANUAL REVIEW" to "needs_review",
        "OTHER ASSETS" to "other_assets"
    )
    val out = StringBuilder()
    out.append("Reward: ").append(item.optString("reward", "Not published")).append("\n")
    out.append("Availability: ").append(item.optString("availability", "Unverified")).append("\n")
    val policyStatus = item.optString("policy_status", "not_checked")
    val policyLabel = when (policyStatus) {
        "fetched_for_review" -> "FETCHED — HUMAN REVIEW REQUIRED"
        "unverified" -> "UNVERIFIED — DO NOT ASSUME PERMISSION"
        "not_checked" -> "NOT CHECKED — OUTSIDE AUTOMATIC SHORTLIST"
        else -> policyStatus.uppercase()
    }
    out.append("AUTOMATIC POLICY SCREEN: ").append(policyLabel).append("\n")
    if (item.optString("policy_checked_at").isNotBlank()) {
        out.append("Policy checked: ").append(item.optString("policy_checked_at")).append("\n")
    }
    if (item.optString("policy_summary").isNotBlank()) {
        out.append(item.optString("policy_summary")).append("\n")
    }
    val policyFlags = item.optJSONArray("policy_flags")
    if (policyFlags != null && policyFlags.length() > 0) {
        out.append("Policy topics to review:\n")
        for (i in 0 until minOf(policyFlags.length(), 8)) {
            val flag = policyFlags.optJSONObject(i) ?: continue
            val matches = flag.optJSONArray("matches")
            val phrases = if (matches == null) "" else (0 until minOf(matches.length(), 8))
                .joinToString(", ") { matches.optString(it) }
            out.append("• ").append(flag.optString("category")).append(": ")
                .append(phrases).append("\n")
        }
    }
    out.append("Scope source: ").append(details.optString("scope_source")).append("\n")
    val cache = details.optJSONObject("scope_cache")
    if (cache != null) {
        val cacheStatus = cache.optString("status", "unknown")
        val ageSeconds = cache.optLong("age_seconds", -1L)
        val ageLabel = if (ageSeconds < 0L) "unknown age" else if (ageSeconds < 3600L) {
            (ageSeconds / 60L).toString() + " minutes old"
        } else {
            (ageSeconds / 3600L).toString() + " hours old"
        }
        out.append("Scope cache: ").append(cacheStatus).append(" · ").append(ageLabel).append("\n")
        if (cache.optString("warning").isNotBlank()) {
            out.append("Cache warning: ").append(cache.optString("warning")).append("\n")
        }
    }
    for ((label, key) in sections) {
        val array = details.optJSONArray(key) ?: continue
        out.append("\n").append(label).append(" (").append(array.length()).append(")\n")
        for (i in 0 until minOf(array.length(), 35)) {
            val asset = array.optJSONObject(i) ?: continue
            out.append("• ").append(asset.optString("asset"))
            if (asset.optString("type").isNotBlank()) out.append(" [").append(asset.optString("type")).append("]")
            if (asset.optString("status").isNotBlank()) out.append(" — ").append(asset.optString("status"))
            if (asset.has("bounty_eligible") && !asset.isNull("bounty_eligible")) {
                out.append("; bounty eligible: ").append(asset.optString("bounty_eligible"))
            }
            if (asset.optString("severity").isNotBlank()) out.append("; severity: ").append(asset.optString("severity"))
            if (asset.optString("instruction").isNotBlank()) out.append("\n  ").append(asset.optString("instruction"))
            if (asset.optString("notes").isNotBlank()) out.append("\n  Note: ").append(asset.optString("notes"))
            out.append("\n")
        }
        if (array.length() > 35) out.append("… ").append(array.length() - 35).append(" more entries omitted here\n")
    }
    val conduct = details.optJSONArray("conduct")
    if (conduct != null && conduct.length() > 0) {
        out.append("\nPROGRAM RULES / CONDUCT\n")
        for (i in 0 until minOf(conduct.length(), 20)) out.append("• ").append(conduct.optString(i)).append("\n")
    }
    out.append("\nAlways re-check the live program policy. Scope can change; ambiguous assets are not approved for testing.")
    return out.toString()
}

private fun discoveryJobSummary(job: JSONObject): String {
    val summary = "Checked " + job.optInt("checked") + " programs; " +
        job.optInt("added") + " new programs saved."
    val warnings = job.optJSONArray("warnings")
    if (warnings == null || warnings.length() == 0) return summary
    val warningText = (0 until minOf(warnings.length(), 3)).joinToString(" · ") {
        warnings.optString(it)
    }
    return summary + " Warning: " + warningText
}

private fun apiCall(path: String, token: String): String {
    val connection = URL("http://127.0.0.1:8765" + path).openConnection() as HttpURLConnection
    connection.requestMethod = "GET"
    connection.connectTimeout = 3500
    connection.readTimeout = 5000
    connection.setRequestProperty("Authorization", "Bearer " + token)
    return try {
        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val body = stream.use { readBounded(it, MAX_API_RESPONSE_BYTES).toString(Charsets.UTF_8) }
        if (code !in 200..299) throw IllegalStateException("API returned HTTP " + code + ": " + body)
        body
    } finally {
        connection.disconnect()
    }
}

private fun apiPost(path: String, token: String, body: String, readTimeoutMs: Int = 5000): String {
    val connection = URL("http://127.0.0.1:8765" + path).openConnection() as HttpURLConnection
    connection.requestMethod = "POST"
    connection.connectTimeout = 3500
    connection.readTimeout = readTimeoutMs
    connection.doOutput = true
    connection.setRequestProperty("Authorization", "Bearer " + token)
    connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
    return try {
        connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val response = stream.use { readBounded(it, MAX_API_RESPONSE_BYTES).toString(Charsets.UTF_8) }
        if (code !in 200..299) throw IllegalStateException("API returned HTTP " + code + ": " + response)
        response
    } finally {
        connection.disconnect()
    }
}



private fun apiDownload(path: String, token: String): ByteArray {
    val connection = URL("http://127.0.0.1:8765" + path).openConnection() as HttpURLConnection
    connection.requestMethod = "GET"
    connection.connectTimeout = 5000
    connection.readTimeout = 30000
    connection.setRequestProperty("Authorization", "Bearer " + token)
    return try {
        val code = connection.responseCode
        if (code !in 200..299) throw IllegalStateException("Backup API returned HTTP " + code)
        connection.inputStream.use { readBounded(it, MAX_BACKUP_BYTES) }
    } finally {
        connection.disconnect()
    }
}

private fun apiUpload(path: String, token: String, bytes: ByteArray): String {
    val connection = URL("http://127.0.0.1:8765" + path).openConnection() as HttpURLConnection
    connection.requestMethod = "POST"
    connection.connectTimeout = 5000
    connection.readTimeout = 30000
    connection.doOutput = true
    connection.setRequestProperty("Authorization", "Bearer " + token)
    connection.setRequestProperty("Content-Type", "application/zip")
    return try {
        connection.outputStream.use { it.write(bytes) }
        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val body = stream.use { readBounded(it, MAX_API_RESPONSE_BYTES).toString(Charsets.UTF_8) }
        if (code !in 200..299) throw IllegalStateException("Restore API returned HTTP " + code + ": " + body)
        body
    } finally {
        connection.disconnect()
    }
}

private fun workspaceFiles(json: JSONObject, key: String): List<WorkspaceFile> {
    val array = json.getJSONArray(key)
    val result = mutableListOf<WorkspaceFile>()
    for (i in 0 until array.length()) {
        val item = array.getJSONObject(i)
        result.add(WorkspaceFile(item.optString("path"), item.optInt("size")))
    }
    return result
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BugHunterScreen() {
    val context = LocalContext.current.applicationContext
    var token by remember { mutableStateOf("") }
    var connected by remember { mutableStateOf(false) }
    var status by rememberSaveable { mutableStateOf("Connect to the Termux engine on this device.") }
    var opportunities by remember { mutableStateOf(listOf<Opportunity>()) }
    var selectedOpportunity by remember { mutableStateOf<Opportunity?>(null) }
    var selectedOpportunityKey by rememberSaveable { mutableStateOf("") }
    var selectedProgramName by rememberSaveable { mutableStateOf("") }
    var selectedProgramProfile by rememberSaveable { mutableStateOf("") }
    var ledger by remember { mutableStateOf(listOf<LedgerLine>()) }
    var ledgerTransactions by remember { mutableStateOf(listOf<LedgerTransaction>()) }
    var ledgerAmount by rememberSaveable { mutableStateOf("") }
    var ledgerCurrency by rememberSaveable { mutableStateOf("USD") }
    var ledgerNote by rememberSaveable { mutableStateOf("") }
    var ledgerProgram by rememberSaveable { mutableStateOf("") }
    var targetInput by rememberSaveable { mutableStateOf("") }
    var scopeFileInput by rememberSaveable { mutableStateOf("") }
    var programIdInput by rememberSaveable { mutableStateOf("") }
    var programUrlInput by rememberSaveable { mutableStateOf("") }
    var policyUrlInput by rememberSaveable { mutableStateOf("") }
    var policySnapshotInput by rememberSaveable { mutableStateOf("") }
    var policyPreviewStatus by rememberSaveable { mutableStateOf("Policy has not been fetched yet.") }
    var authorizedAssetsInput by rememberSaveable { mutableStateOf("") }
    var excludedAssetsInput by rememberSaveable { mutableStateOf("") }
    var authorizationExpiryInput by rememberSaveable { mutableStateOf("") }
    var reviewerInput by rememberSaveable { mutableStateOf("") }
    var authorizationConfirmed by rememberSaveable { mutableStateOf(false) }
    var discoveryStatus by rememberSaveable { mutableStateOf("No discovery run yet.") }
    var findings by remember { mutableStateOf(listOf<WorkspaceFile>()) }
    var evidence by remember { mutableStateOf(listOf<WorkspaceFile>()) }
    var reports by remember { mutableStateOf(listOf<WorkspaceFile>()) }
    var approvals by remember { mutableStateOf(listOf<ApprovedTarget>()) }
    var scopePreview by rememberSaveable { mutableStateOf("No scope.md found in the project folder.") }
    var telegramConfigured by remember { mutableStateOf(false) }
    var engagementStatus by rememberSaveable { mutableStateOf("No engagement has been run.") }
    var assessmentStatus by rememberSaveable { mutableStateOf("No local assessment has been run.") }
    var emergencyStopStatus by rememberSaveable { mutableStateOf("Global network stop is not active.") }
    var assessmentRunning by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val latestConnected by rememberUpdatedState(connected)
    val latestBusy by rememberUpdatedState(busy)
    var activeSection by rememberSaveable { mutableStateOf("Dashboard") }
    var auditSummary by rememberSaveable { mutableStateOf("No source audit report found.") }
    var verificationSummary by rememberSaveable { mutableStateOf("No verification workspaces found.") }
    var auditCandidates by remember { mutableStateOf(listOf<AuditFinding>()) }
    var localAssessmentFindings by remember { mutableStateOf(listOf<LocalAssessmentFinding>()) }
    var assessmentHistory by remember { mutableStateOf(listOf<AssessmentHistoryItem>()) }
    var openedFileTitle by remember { mutableStateOf<String?>(null) }
    var openedFileContent by rememberSaveable { mutableStateOf("") }
    var backupStatus by rememberSaveable { mutableStateOf("No backup or restore operation yet.") }
    var bootStatus by rememberSaveable { mutableStateOf("Automatic startup has not been configured from this app.") }
    var exportPath by rememberSaveable { mutableStateOf("") }
    var exportFormat by rememberSaveable { mutableStateOf("markdown") }
    var exportStatus by rememberSaveable { mutableStateOf("") }
    var showAllLocalFindings by rememberSaveable { mutableStateOf(false) }
    var findingSearchQuery by rememberSaveable { mutableStateOf("") }
    var triageStatus by rememberSaveable { mutableStateOf("No finding has been triaged from the app yet.") }
    var reportDraftStatus by rememberSaveable { mutableStateOf("No report draft generated from a finding yet.") }
    val sections = listOf("Dashboard", "Programs", "Workspace", "Findings", "Verification", "Finance", "Reports", "Settings")
    val scope = rememberCoroutineScope()
    val createBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        if (uri != null) scope.launch {
            try {
                val bytes = withContext(Dispatchers.IO) { apiDownload("/workspace/backup", token) }
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                        ?: throw IllegalStateException("Could not open backup destination")
                }
                backupStatus = "Backup saved. Only redacted findings, evidence, reports, drafts, and assessment history are included."
            } catch (error: Exception) {
                backupStatus = "Backup failed: " + (error.message ?: "unknown error")
            }
        }
    }
    val exportReportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) scope.launch {
            try {
                val encodedPath = java.net.URLEncoder.encode(exportPath, "UTF-8")
                val encodedFormat = java.net.URLEncoder.encode(exportFormat, "UTF-8")
                val bytes = withContext(Dispatchers.IO) {
                    apiDownload("/reports/export?path=" + encodedPath + "&format=" + encodedFormat, token)
                }
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                        ?: throw IllegalStateException("Could not open export destination")
                }
                exportStatus = "Report exported as " + exportFormat.uppercase() + "."
            } catch (error: Exception) {
                exportStatus = "Report export failed: " + (error.message ?: "unknown error")
            }
        }
    }
    val restoreBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) scope.launch {
            try {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { readBounded(it, MAX_BACKUP_BYTES) }
                        ?: throw IllegalStateException("Could not read selected backup")
                }
                val result = withContext(Dispatchers.IO) { apiUpload("/workspace/restore", token, bytes) }
                val payload = JSONObject(result)
                backupStatus = "Restored " + payload.optInt("restored_count") +
                    " file(s); skipped " + payload.optInt("skipped_count") + " existing file(s). Refresh to reload workspace."
            } catch (error: Exception) {
                backupStatus = "Restore failed: " + (error.message ?: "unknown error")
            }
        }
    }

    LaunchedEffect(connected, token) {
        if (connected && token.isNotBlank()) {
            while (true) {
                delay(30000)
                try {
                    val payload = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/opportunities?limit=100", token))
                    }
                    val list = payload.getJSONArray("opportunities")
                    val parsed = mutableListOf<Opportunity>()
                    for (i in 0 until list.length()) {
                        val item = list.getJSONObject(i)
                        parsed.add(Opportunity(
                            item.optString("name", item.optString("handle")),
                            item.optString("platform"), item.optString("handle"),
                            item.optString("reward"), item.optString("url"), item.optInt("score"),
                            formatOpportunityDetails(item)
                        ))
                    }
                    opportunities = parsed
                    val job = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/opportunities/status", token))
                    }
                    discoveryStatus = when (job.optString("status")) {
                        "running" -> "Discovery running…"
                        "completed" -> discoveryJobSummary(job)
                        "failed" -> "Discovery failed: " + job.optString("error")
                        else -> discoveryStatus
                    }
                    val engagement = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/engagement/status", token))
                    }
                    val assessment = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/assessment/status", token))
                    }
                    val emergency = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/emergency/status", token))
                    }
                    emergencyStopStatus = if (emergency.optBoolean("active")) {
                        "GLOBAL STOP ACTIVE — " + emergency.optString("reason", "network activity blocked")
                    } else {
                        "Global network stop is not active."
                    }
                    assessmentRunning = assessment.optString("status") in listOf("queued", "running")
                    localAssessmentFindings = parseLocalAssessmentFindings(assessment)
                    assessmentStatus = when (assessment.optString("status")) {
                        "queued" -> "Assessment queued…"
                        "running" -> "Running phase: " + assessment.optString("phase")
                        "completed" -> "Completed. Report draft: " + assessment.optString("report")
                        "stopped" -> "Stopped: " + assessment.optString("stop_reason")
                        "failed" -> "Failed: " + assessment.optString("error")
                        else -> assessmentStatus
                    }
                    engagementStatus = when (engagement.optString("status")) {
                        "running" -> "Running: " + engagement.optString("config")
                        "completed" -> {
                            val result = engagement.optJSONObject("result")
                            "Completed: " + engagement.optString("config") + " · Report: " +
                                (result?.optString("report") ?: "not generated")
                        }
                        "failed" -> "Failed: " + engagement.optString("error")
                        else -> "Idle"
                    }
                } catch (error: Exception) {
                    // A failed heartbeat must mark the engine disconnected. The saved-token
                    // reconnect loop below will retry without requiring another manual tap.
                    connected = false
                    status = "Termux engine unavailable. Reconnecting automatically…"
                }
            }
        }
    }

    fun runFindingTriage(path: String) {
        if (!connected || token.isBlank() || busy) return
        busy = true
        triageStatus = "Running the 7-question triage gate for " + path + "…"
        scope.launch {
            try {
                val response = withContext(Dispatchers.IO) {
                    apiPost("/finding/triage", token, JSONObject().put("path", path).toString())
                }
                val result = JSONObject(response)
                triageStatus = result.optString("verdict", "UNKNOWN") + " · " + path + "\n" +
                    result.optString("output", "No triage details returned.")
            } catch (error: Exception) {
                triageStatus = "Triage failed: " + (error.message ?: "unknown error")
            } finally {
                busy = false
            }
        }
    }

    fun generateReportDraft(path: String, platform: String) {
        if (!connected || token.isBlank() || busy) return
        busy = true
        reportDraftStatus = "Generating " + platform + " report draft for " + path + "…"
        scope.launch {
            try {
                val response = withContext(Dispatchers.IO) {
                    apiPost("/reports/draft", token, JSONObject()
                        .put("path", path)
                        .put("platform", platform)
                        .toString())
                }
                val result = JSONObject(response)
                val draftPath = result.optString("path")
                if (draftPath.isBlank()) throw IllegalStateException("Termux did not return the saved draft path.")
                val filePayload = withContext(Dispatchers.IO) {
                    apiPost("/workspace/file", token, JSONObject().put("path", draftPath).toString())
                }
                val file = JSONObject(filePayload)
                openedFileTitle = file.optString("path")
                openedFileContent = file.optString("content") +
                    if (file.optInt("redactions") > 0) "\\n\\n[Security] " + file.optInt("redactions") + " sensitive value(s) redacted." else ""
                reports = (reports.filterNot { it.path == draftPath } +
                    WorkspaceFile(draftPath, result.optInt("size"))).sortedBy { it.path }
                reportDraftStatus = "Draft saved: " + draftPath +
                    "\\nReview the contents and current program policy before submission. Nothing was submitted."
            } catch (error: Exception) {
                val detail = error.message ?: "unknown error"
                val body = detail.substringAfter(": ", "")
                val apiError = runCatching { JSONObject(body) }.getOrNull()
                val verdict = apiError?.optString("verdict").orEmpty()
                reportDraftStatus = if (verdict.isNotBlank()) {
                    "Report blocked by triage: " + verdict + "\\n" +
                        apiError?.optString("triage_output").orEmpty()
                } else {
                    "Report draft failed: " + detail
                }
            } finally {
                busy = false
            }
        }
    }

    fun openWorkspaceFile(path: String) {
        scope.launch {
            try {
                val payload = withContext(Dispatchers.IO) {
                    apiPost("/workspace/file", token, JSONObject().put("path", path).toString())
                }
                val result = JSONObject(payload)
                openedFileTitle = result.optString("path")
                openedFileContent = result.optString("content") +
                    if (result.optInt("redactions") > 0) "\\n\\n[Security] " + result.optInt("redactions") + " sensitive value(s) redacted." else ""
            } catch (error: Exception) {
                status = "Could not open artifact: " + (error.message ?: "unknown error")
            }
        }
    }

    fun refresh() {
        if (token.isBlank()) {
            status = "Paste the API token printed by python -m cbh.api in Termux."
            return
        }
        busy = true
        scope.launch {
            var authenticated = false
            try {
                withContext(Dispatchers.IO) { apiCall("/health", token) }
                withContext(Dispatchers.IO) { TokenVault.save(context, token) }
                authenticated = true
                connected = true
                status = "Connected to the local Termux engine."
                val payload = withContext(Dispatchers.IO) {
                    listOf(
                        apiCall("/opportunities?limit=100", token),
                        apiCall("/ledger", token),
                        apiCall("/workspace", token),
                        apiCall("/engagement/status", token),
                        apiCall("/opportunities/status", token),
                        apiCall("/assessment/status", token),
                        apiCall("/assessment/history", token)
                    )
                }
                val list = JSONObject(payload[0]).getJSONArray("opportunities")
                val parsed = mutableListOf<Opportunity>()
                for (i in 0 until list.length()) {
                    val item = list.getJSONObject(i)
                    parsed.add(Opportunity(
                        item.optString("name", item.optString("handle")),
                        item.optString("platform"), item.optString("handle"),
                        item.optString("reward"), item.optString("url"), item.optInt("score"),
                        formatOpportunityDetails(item)
                    ))
                }
                val ledgerJson = JSONObject(payload[1])
                val summary = ledgerJson.getJSONArray("summary")
                val lines = mutableListOf<LedgerLine>()
                for (i in 0 until summary.length()) {
                    val item = summary.getJSONObject(i)
                    lines.add(LedgerLine(
                        item.optString("currency") + " " + item.optString("kind"),
                        item.optString("total")
                    ))
                }
                val transactionArray = ledgerJson.optJSONArray("transactions")
                val transactionRows = mutableListOf<LedgerTransaction>()
                if (transactionArray != null) {
                    for (i in 0 until minOf(transactionArray.length(), 100)) {
                        val item = transactionArray.optJSONObject(i) ?: continue
                        transactionRows.add(LedgerTransaction(
                            item.optString("kind").uppercase(),
                            item.optString("amount"),
                            item.optString("currency", "USD"),
                            item.optString("note"),
                            item.optString("program"),
                            item.optString("created_at")
                        ))
                    }
                }
                ledgerTransactions = transactionRows
                val workspace = JSONObject(payload[2])
                val scope = workspace.getJSONObject("scope")
                scopePreview = if (scope.optBoolean("exists")) {
                    scope.optString("preview")
                } else {
                    "No scope.md found. Import a program scope in Termux before recon."
                }
                val targetArray = workspace.getJSONArray("approved_targets")
                val targetList = mutableListOf<ApprovedTarget>()
                for (i in 0 until targetArray.length()) {
                    val item = targetArray.getJSONObject(i)
                    targetList.add(ApprovedTarget(
                        item.optString("file"), item.optString("target"), item.optString("scope_file"),
                        item.optString("scope_preview"),
                        item.optString("authorization_status", "missing")
                    ))
                }
                val latestAssessment = JSONObject(payload[5])
                localAssessmentFindings = parseLocalAssessmentFindings(latestAssessment)
                assessmentHistory = parseAssessmentHistory(payload[6])
                assessmentRunning = latestAssessment.optString("status") in listOf("queued", "running")
                assessmentStatus = when (latestAssessment.optString("status")) {
                    "queued" -> "Assessment queued…"
                    "running" -> "Running phase: " + latestAssessment.optString("phase")
                    "completed" -> "Completed. Report draft: " + latestAssessment.optString("report")
                    "stopped" -> "Stopped: " + latestAssessment.optString("stop_reason")
                    "failed" -> "Failed: " + latestAssessment.optString("error")
                    else -> assessmentStatus
                }
                val discovery = JSONObject(payload[4])
                discoveryStatus = when (discovery.optString("status")) {
                    "running" -> "Discovery is running…"
                    "completed" -> discoveryJobSummary(discovery)
                    "failed" -> "Discovery failed: " + discovery.optString("error")
                    else -> "No discovery run yet."
                }
                opportunities = parsed
                ledger = lines
                findings = workspaceFiles(workspace, "findings")
                evidence = workspaceFiles(workspace, "evidence")
                reports = workspaceFiles(workspace, "reports")
                val audit = workspace.optJSONObject("audit_summary")
                auditSummary = if (audit != null && audit.optBoolean("available")) {
                    "Scanner: " + audit.optString("scanner") +
                        " · Version: " + audit.optString("version") +
                        "\\nCreated: " + audit.optString("created_at") +
                        "\\nFiles scanned: " + audit.optInt("files_scanned") +
                        "\\nCandidate findings: " + audit.optInt("finding_count") +
                        "\\nCandidates are not confirmed vulnerabilities."
                } else {
                    "No readable source-scan-v4.0-report.json found beside the repository."
                }
                val candidateArray = workspace.optJSONArray("audit_candidates")
                val candidateList = mutableListOf<AuditFinding>()
                if (candidateArray != null) {
                    for (i in 0 until candidateArray.length()) {
                        val item = candidateArray.optJSONObject(i) ?: continue
                        candidateList.add(AuditFinding(
                            item.optString("file"), item.optInt("line"), item.optString("category"),
                            item.optInt("risk_score"), item.optString("priority"), item.optString("confidence"),
                            item.optString("function"), item.optString("trace")
                        ))
                    }
                }
                auditCandidates = candidateList
                val counts = workspace.optJSONObject("verification_status_counts")
                verificationSummary = if (counts != null) {
                    var total = 0
                    val states = mutableListOf<String>()
                    val keys = counts.keys()
                    while (keys.hasNext()) {
                        val key = keys.next()
                        val count = counts.optInt(key)
                        total += count
                        states.add(key + ": " + count)
                    }
                    "Total workspaces: " + total +
                        if (states.isEmpty()) "" else "\\n" + states.joinToString(" · ")
                } else {
                    "Verification summary unavailable."
                }

                approvals = targetList
                telegramConfigured = workspace.optBoolean("telegram_configured")
                val job = JSONObject(payload[3])
                engagementStatus = when (job.optString("status")) {
                    "running" -> "Running: " + job.optString("config")
                    "completed" -> {
                        val completed = job.optJSONObject("result")
                        "Completed: " + job.optString("config") + " · Report: " +
                            (completed?.optString("report") ?: "not generated")
                    }
                    "failed" -> "Failed: " + job.optString("error")
                    else -> "Idle"
                }
                connected = true
                status = "Connected to the local Termux engine."
            } catch (error: Exception) {
                connected = authenticated
                status = if (authenticated) {
                    "Connected, but some workspace data could not be refreshed: " + (error.message ?: "temporary API error")
                } else {
                    error.message ?: "Could not connect. Check that the Termux API is running."
                }
            } finally {
                busy = false
            }
        }
    }

    LaunchedEffect(opportunities, selectedOpportunityKey) {
        if (selectedOpportunityKey.isNotBlank() && selectedOpportunity == null) {
            selectedOpportunity = opportunities.firstOrNull {
                it.platform + ":" + it.handle == selectedOpportunityKey
            }
        }
    }

    LaunchedEffect(Unit) {
        val savedToken = withContext(Dispatchers.IO) { TokenVault.load(context) }
        if (!savedToken.isNullOrBlank()) {
            token = savedToken
            status = "Saved secure connection found. Reconnecting…"
            refresh()
        }
    }

    // Retry the saved local connection while the app is open. Read the latest
    // connection/busy state on every tick to avoid stale Compose state captures.
    LaunchedEffect(token, connected) {
        if (token.isNotBlank() && !connected) {
            while (true) {
                delay(15000)
                if (!latestConnected && !latestBusy) refresh()
            }
        }
    }

    fun startDiscovery() {
        if (token.isBlank()) {
            status = "Connect to the Termux engine first."
            return
        }
        busy = true
        scope.launch {
            var completed = false
            try {
                withContext(Dispatchers.IO) { apiPost("/opportunities/refresh", token, "{}") }
                discoveryStatus = "Discovery running…"
                for (attempt in 0 until 90) {
                    delay(1000)
                    val job = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/opportunities/status", token))
                    }
                    val state = job.optString("status")
                    discoveryStatus = when (state) {
                        "running" -> "Discovery running…"
                        "completed" -> discoveryJobSummary(job)
                        "failed" -> "Discovery failed: " + job.optString("error")
                        else -> "Waiting for discovery…"
                    }
                    if (state == "completed") {
                        completed = true
                        break
                    }
                    if (state == "failed") break
                }
                status = if (completed) "Discovery complete. Program details refreshed." else discoveryStatus
            } catch (error: Exception) {
                status = error.message ?: "Could not complete bounty discovery."
            } finally {
                busy = false
            }
            if (completed) refresh()
        }
    }

    fun recordTransaction(kind: String) {
        val amount = ledgerAmount.toDoubleOrNull()
        if (amount == null || amount <= 0.0 || !amount.isFinite()) {
            status = "Enter a valid positive amount."
            return
        }
        busy = true
        scope.launch {
            var shouldRefresh = false
            try {
                val body = JSONObject()
                    .put("kind", kind)
                    .put("amount", amount)
                    .put("currency", ledgerCurrency.trim().ifBlank { "USD" })
                    .put("note", ledgerNote)
                    .put("program", ledgerProgram)
                    .toString()
                withContext(Dispatchers.IO) { apiPost("/ledger", token, body) }
                ledgerAmount = ""
                ledgerNote = ""
                status = if (kind == "income") "Bounty income recorded." else "Expense recorded."
                shouldRefresh = true
            } catch (error: Exception) {
                status = error.message ?: "Could not save ledger entry."
            } finally {
                busy = false
            }
            if (shouldRefresh) refresh()
        }
    }

    fun fetchPolicyPreview() {
        // Program selection has already completed an authenticated API request. Do not
        // gate this follow-up fetch on the separately refreshed health/connected flag:
        // that flag can lag behind selection and silently skip policy retrieval.
        if (token.isBlank() || busy) {
            policyPreviewStatus = if (token.isBlank()) {
                "Policy fetch blocked: reconnect to the Termux engine first."
            } else {
                "Policy fetch is already running."
            }
            return
        }
        if (policyUrlInput.isBlank()) {
            policyPreviewStatus = "Enter the official program policy URL first."
            return
        }
        busy = true
        policyPreviewStatus = "Fetching the current policy securely…"
        scope.launch {
            try {
                val response = withContext(Dispatchers.IO) {
                    apiPost("/authorization/preview", token,
                        JSONObject().put("policy_url", policyUrlInput.trim()).toString(),
                        30000)
                }
                val result = JSONObject(response)
                if (!result.optBoolean("fetched")) {
                    throw IllegalStateException("The policy page could not be fetched.")
                }
                val snapshot = result.optString("policy_snapshot")
                if (snapshot.length < 80) {
                    throw IllegalStateException("The fetched page did not contain enough readable policy text.")
                }
                policySnapshotInput = snapshot
                policyUrlInput = result.optString("policy_url", policyUrlInput)
                authorizationConfirmed = false
                policyPreviewStatus = "Fetched " + result.optInt("bytes") +
                    " bytes · SHA-256 " + result.optString("sha256").take(16) +
                    "… Review the text below and confirm the exact eligible assets and exclusions."
                status = "Current policy loaded into the authorization form. No target was tested."
            } catch (error: Exception) {
                policyPreviewStatus = "Policy fetch failed: " + (error.message ?: "unknown error")
            } finally {
                busy = false
            }
        }
    }

    fun approveTarget() {
        if (token.isBlank()) {
            status = "Connect to the Termux engine first."
            return
        }
        if (targetInput.isBlank() || scopeFileInput.isBlank() || programIdInput.isBlank() ||
            programUrlInput.isBlank() || policyUrlInput.isBlank() || policySnapshotInput.isBlank() ||
            authorizedAssetsInput.isBlank() || authorizationExpiryInput.isBlank() ||
            reviewerInput.isBlank() || !authorizationConfirmed) {
            status = "Complete the policy evidence and explicitly confirm current program authorization first."
            return
        }
        busy = true
        scope.launch {
            var shouldRefresh = false
            try {
                val assetsIn = org.json.JSONArray()
                authorizedAssetsInput.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { assetsIn.put(it) }
                val assetsOut = org.json.JSONArray()
                excludedAssetsInput.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { assetsOut.put(it) }
                val evidenceBody = JSONObject()
                    .put("program_id", programIdInput.trim())
                    .put("program_url", programUrlInput.trim())
                    .put("policy_url", policyUrlInput.trim())
                    .put("policy_snapshot", policySnapshotInput)
                    .put("scope_file", scopeFileInput.trim())
                    .put("assets_in_scope", assetsIn)
                    .put("assets_out_of_scope", assetsOut)
                    .put("expires_at", authorizationExpiryInput.trim())
                    .put("reviewed_by", reviewerInput.trim())
                    .put("authorization_confirmed", true)
                    .toString()
                val evidenceResponse = withContext(Dispatchers.IO) {
                    apiPost("/authorization/record", token, evidenceBody)
                }
                val evidence = JSONObject(evidenceResponse)
                val approvalBody = JSONObject()
                    .put("target", targetInput.trim())
                    .put("scope_file", scopeFileInput.trim())
                    .put("authorization_file", evidence.optString("authorization_file"))
                    .toString()
                val response = withContext(Dispatchers.IO) {
                    apiPost("/targets/approve", token, approvalBody)
                }
                val result = JSONObject(response)
                val approvedConfig = result.optString("file")
                if (approvedConfig.isBlank()) {
                    throw IllegalStateException("Target approval was saved without a runnable configuration file.")
                }
                // The operator has just explicitly confirmed authorization and the
                // backend has revalidated policy, scope, expiry, and exact target.
                // Start only the existing non-intrusive, scope-enforced recon pipeline.
                try {
                    val startResponse = withContext(Dispatchers.IO) {
                        apiPost("/engagement/run", token,
                            JSONObject().put("config", approvedConfig).toString())
                    }
                    val started = JSONObject(startResponse).optBoolean("started")
                    if (!started) throw IllegalStateException("Termux did not confirm that reconnaissance started.")
                    engagementStatus = "Started: " + approvedConfig
                    status = "Authorization verified. Exact target approved and safe scope reconnaissance started."
                } catch (startError: Exception) {
                    status = "Target approved, but reconnaissance did not start: " +
                        (startError.message ?: "unknown error") +
                        ". You can retry from the approved target in Workspace."
                }
                targetInput = ""
                scopeFileInput = ""
                programIdInput = ""
                programUrlInput = ""
                policyUrlInput = ""
                policySnapshotInput = ""
                authorizedAssetsInput = ""
                excludedAssetsInput = ""
                authorizationExpiryInput = ""
                reviewerInput = ""
                authorizationConfirmed = false
                shouldRefresh = true
            } catch (error: Exception) {
                status = error.message ?: "Could not approve target."
            } finally {
                busy = false
            }
            if (shouldRefresh) refresh()
        }
    }

    fun startEngagement(configFile: String) {
        if (token.isBlank()) {
            status = "Connect to the Termux engine first."
            return
        }
        busy = true
        scope.launch {
            var shouldRefresh = false
            try {
                val body = JSONObject().put("config", configFile).toString()
                val response = withContext(Dispatchers.IO) {
                    apiPost("/engagement/run", token, body)
                }
                engagementStatus = "Started: " + configFile
                status = response
                shouldRefresh = true
            } catch (error: Exception) {
                status = error.message ?: "Could not start engagement."
            } finally {
                busy = false
            }
            if (shouldRefresh) refresh()
        }
    }

    fun startAssessment() {
        if (token.isBlank()) {
            status = "Connect to the Termux engine first."
            return
        }
        busy = true
        scope.launch {
            try {
                val body = JSONObject()
                    .put("mode", "local_only")
                    .put("program", selectedProgramName)
                    .toString()
                withContext(Dispatchers.IO) { apiPost("/assessment/start", token, body) }
                assessmentRunning = true
                assessmentStatus = "Local assessment started…"
                status = "One-tap local assessment started. Live-target testing remains blocked."
                for (attempt in 0 until 300) {
                    delay(1000)
                    val job = withContext(Dispatchers.IO) {
                        JSONObject(apiCall("/assessment/status", token))
                    }
                    val state = job.optString("status")
                    localAssessmentFindings = parseLocalAssessmentFindings(job)
                    assessmentRunning = state in listOf("queued", "running")
                    assessmentStatus = when (state) {
                        "queued" -> "Assessment queued…"
                        "running" -> "Running phase: " + job.optString("phase")
                        "completed" -> "Completed. Report draft: " + job.optString("report")
                        "stopped" -> "Stopped: " + job.optString("stop_reason")
                        "failed" -> "Failed: " + job.optString("error")
                        else -> assessmentStatus
                    }
                    if (!assessmentRunning) break
                }
            } catch (error: Exception) {
                assessmentStatus = error.message ?: "Could not start local assessment."
            } finally {
                busy = false
            }
        }
    }

    fun stopAssessment() {
        if (token.isBlank()) return
        scope.launch {
            try {
                withContext(Dispatchers.IO) { apiPost("/assessment/stop", token, "{}") }
                assessmentStatus = "Emergency stop requested…"
            } catch (error: Exception) {
                assessmentStatus = error.message ?: "Could not request emergency stop."
            }
        }
    }

    fun stopAllNetwork() {
        if (token.isBlank()) return
        scope.launch {
            try {
                val response = withContext(Dispatchers.IO) {
                    apiPost("/emergency/stop", token, JSONObject().put("reason", "Android operator emergency stop").toString())
                }
                emergencyStopStatus = "GLOBAL STOP ACTIVE — all network recon is blocked."
                status = response
            } catch (error: Exception) {
                emergencyStopStatus = error.message ?: "Could not activate global emergency stop."
            }
        }
    }

    fun resumeNetwork() {
        if (token.isBlank()) return
        scope.launch {
            try {
                withContext(Dispatchers.IO) { apiPost("/emergency/reset", token, "{}") }
                emergencyStopStatus = "Global network stop cleared by operator."
            } catch (error: Exception) {
                emergencyStopStatus = error.message ?: "Could not clear global emergency stop."
            }
        }
    }

    MaterialTheme {
        Scaffold(
            topBar = { TopAppBar(title = { Text("BugHunter AI · " + activeSection) }) },
            bottomBar = {
                NavigationBar {
                    sections.forEach { section ->
                        NavigationBarItem(
                            selected = activeSection == section,
                            onClick = { activeSection = section },
                            icon = { Text(section.take(1)) },
                            label = { Text(section) }
                        )
                    }
                }
            }
        ) { padding ->
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (activeSection == "Dashboard") {
                item {
                    val nextApprovedTarget = approvals.firstOrNull {
                        it.authorizationStatus == "evidence_valid" && it.scopePreview.isNotBlank()
                    }
                    val engagementRunning = engagementStatus.startsWith("Running:") || engagementStatus.startsWith("Started:")
                    val engagementCompleted = engagementStatus.startsWith("Completed:")
                    val nextSection = when {
                        !connected -> "Dashboard"
                        opportunities.isEmpty() || selectedProgramName.isBlank() -> "Programs"
                        approvals.none { it.authorizationStatus == "evidence_valid" && it.scopePreview.isNotBlank() } -> "Workspace"
                        engagementRunning -> "Workspace"
                        engagementCompleted -> "Findings"
                        findings.isNotEmpty() -> "Findings"
                        reports.isNotEmpty() -> "Reports"
                        else -> "Workspace"
                    }
                    val nextTitle = when {
                        !connected -> "Connect BugHunterAI"
                        opportunities.isEmpty() -> "Find a bounty program"
                        selectedProgramName.isBlank() -> "Choose a bounty program"
                        nextApprovedTarget == null -> "Review scope and approve a target"
                        engagementRunning -> "Reconnaissance is running"
                        engagementCompleted -> "Review reconnaissance results"
                        findings.isNotEmpty() -> "Review potential findings"
                        reports.isNotEmpty() -> "Review your report draft"
                        else -> "Start permitted reconnaissance"
                    }
                    val nextHelp = when {
                        !connected -> "Connect the local Termux engine first. Your work stays on this device."
                        opportunities.isEmpty() -> "Discover available programs. Then choose a program and check its current official policy."
                        selectedProgramName.isBlank() -> "Open Programs, choose your program, and select IMPORT SCOPE."
                        nextApprovedTarget == null -> "Open Workspace. Read the current HackerOne policy, complete the authorization evidence, and approve only an exact in-scope asset."
                        engagementRunning -> "The approved-target workflow is running. Refresh the connection to check its latest status."
                        engagementCompleted -> "Reconnaissance has completed. Review its leads in Findings; these are not confirmed vulnerabilities."
                        findings.isNotEmpty() -> "Inspect each lead, verify evidence, and prepare a report only for a genuine issue."
                        reports.isNotEmpty() -> "Open Reports to review the draft. You must submit it yourself through HackerOne."
                        else -> "Run the saved, policy-checked reconnaissance job for the approved target."
                    }
                    val nextButton = when {
                        !connected -> "Connect now"
                        opportunities.isEmpty() -> "Discover programs"
                        selectedProgramName.isBlank() -> "Open Programs"
                        nextApprovedTarget == null -> "Open Workspace"
                        engagementRunning -> "Refresh status"
                        engagementCompleted || findings.isNotEmpty() -> "Open Findings"
                        reports.isNotEmpty() -> "Open Reports"
                        else -> "Start scope reconnaissance"
                    }
                    Card {
                        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("START HERE · GUIDED BOUNTY WORKFLOW", style = MaterialTheme.typography.labelLarge)
                            Text(nextTitle, style = MaterialTheme.typography.titleLarge)
                            Text(nextHelp, style = MaterialTheme.typography.bodyMedium)
                            Button(
                                onClick = {
                                    when {
                                        !connected -> refresh()
                                        opportunities.isEmpty() -> startDiscovery()
                                        selectedProgramName.isBlank() -> activeSection = "Programs"
                                        nextApprovedTarget == null -> activeSection = "Workspace"
                                        engagementRunning -> refresh()
                                        engagementCompleted || findings.isNotEmpty() -> activeSection = "Findings"
                                        reports.isNotEmpty() -> activeSection = "Reports"
                                        else -> startEngagement(nextApprovedTarget.file)
                                    }
                                },
                                enabled = !busy,
                                modifier = Modifier.fillMaxWidth()
                            ) { Text(nextButton) }
                            Text(
                                "Safety: only approved targets can run scope recon. Findings are leads, not confirmed bugs. Report submission and payout remain HackerOne account actions.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                item {
                    val checklistEngagementCompleted = engagementStatus.startsWith("Completed:")
                    val workflowSteps = listOf(
                        "Program selected" to selectedProgramName.isNotBlank(),
                        "Scope imported" to (scopePreview.isNotBlank() && !scopePreview.startsWith("No scope.md found")),
                        "Target authorization valid" to approvals.any { it.authorizationStatus == "evidence_valid" },
                        "Reconnaissance completed" to checklistEngagementCompleted,
                        "Findings available to review" to (findings.isNotEmpty() || auditCandidates.isNotEmpty()),
                        "Report draft saved" to reports.isNotEmpty()
                    )
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                            Text("YOUR BOUNTY CHECKLIST", style = MaterialTheme.typography.titleMedium)
                            Text("These indicators reflect information saved by the app. A checkmark means the app has that record; it does not mean HackerOne accepted a vulnerability or awarded a bounty.", style = MaterialTheme.typography.bodySmall)
                            workflowSteps.forEach { (label, complete) ->
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                                    Text(if (complete) "✓" else "○", color = if (complete) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                                    Text(label, style = MaterialTheme.typography.bodyMedium)
                                    Spacer(Modifier.weight(1f))
                                    Text(if (complete) "Done" else "Pending", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("LOCAL ENGINE", style = MaterialTheme.typography.labelLarge)
                            Text(status, style = MaterialTheme.typography.bodyMedium)
                            OutlinedTextField(
                                value = token, onValueChange = { token = it },
                                label = { Text("Termux API token") },
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            Button(onClick = { refresh() }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                                Text(if (busy) "Connecting…" else "Connect / Refresh")
                            }
                            TextButton(
                                onClick = {
                                    scope.launch {
                                        withContext(Dispatchers.IO) { TokenVault.clear(context) }
                                        token = ""
                                        connected = false
                                        status = "Disconnected. The saved encrypted token was cleared."
                                    }
                                },
                                enabled = !busy
                            ) { Text("Disconnect and forget token") }
                            Text(if (connected) "Connected" else "Not connected",
                                color = if (connected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("ONE-TAP LOCAL ASSESSMENT", style = MaterialTheme.typography.titleMedium)
                            Text(if (selectedProgramName.isBlank()) "No bounty program selected. This run scans local files only." else "Selected program: " + selectedProgramName + " · Policy: NOT VERIFIED", style = MaterialTheme.typography.bodySmall)
                            Text(assessmentStatus, style = MaterialTheme.typography.bodySmall)
                            Text("Scans local source and supported documents, runs static checks and offline synthetic impact simulation, saves evidence and a report draft. No target network requests, no live exploit tests, and no automatic submission.",
                                style = MaterialTheme.typography.bodySmall)
                            Button(
                                onClick = { startAssessment() },
                                enabled = connected && !busy && !assessmentRunning,
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Start Full Local Assessment") }
                            OutlinedButton(
                                onClick = { stopAssessment() },
                                enabled = connected && assessmentRunning,
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Stop Local Assessment") }
                            Text(emergencyStopStatus, style = MaterialTheme.typography.bodySmall,
                                color = if (emergencyStopStatus.contains("ACTIVE")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                            Button(
                                onClick = { stopAllNetwork() },
                                // Emergency stop must remain usable while another UI task is busy.
                                // It uses its own coroutine and must never be gated by the normal busy flag.
                                enabled = connected && token.isNotBlank(),
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                            ) { Text("Emergency Stop — All Network Activity") }
                            OutlinedButton(
                                onClick = { resumeNetwork() },
                                enabled = connected && !busy,
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Resume Network Activity") }
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("WORKSPACE OVERVIEW", style = MaterialTheme.typography.titleMedium)
                            Text("Saved programs: " + opportunities.size)
                            Text("Audit candidates: " + auditCandidates.size + " loaded")
                            Text("Evidence files: " + evidence.size + " · Report drafts: " + reports.size)
                            Text(if (connected) "Engine connected" else "Engine disconnected")
                        }
                    }
                }
                }
                if (activeSection == "Programs") {
                item {
                    Text("BOUNTY OPPORTUNITIES", style = MaterialTheme.typography.titleMedium)
                    Text(opportunities.size.toString() + " saved opportunities")
                    Text(discoveryStatus, style = MaterialTheme.typography.bodySmall)
                    Button(
                        onClick = { startDiscovery() },
                        enabled = connected && !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Discover / refresh bounty programs") }
                }
                if (opportunities.isEmpty()) {
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("NO PROGRAMS LOADED YET", style = MaterialTheme.typography.titleSmall)
                                Text("Tap Discover / refresh bounty programs above. BugHunterAI will ask its local Termux engine to update the list. You do not need to type a terminal command.", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                } else {
                    items(opportunities) { item ->
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(item.name, style = MaterialTheme.typography.titleSmall)
                                Text(item.platform + " · " + item.handle)
                                Text("Score: " + item.score + if (item.reward.isNotBlank()) " · " + item.reward else "")
                                if (item.url.isNotBlank()) Text(item.url, style = MaterialTheme.typography.bodySmall)
                                TextButton(onClick = { selectedOpportunityKey = item.platform + ":" + item.handle; selectedOpportunity = item }) { Text("View full program details and scope") }
                            }
                        }
                    }
                }
                }
                if (activeSection == "Finance") {
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("BOUNTY INCOME & EXPENSES", style = MaterialTheme.typography.titleMedium)
                            Text("TOTALS BY CURRENCY", style = MaterialTheme.typography.labelLarge)
                            if (ledger.isEmpty()) {
                                Text("No ledger entries recorded yet.", style = MaterialTheme.typography.bodySmall)
                            } else {
                                ledger.forEach { line ->
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(line.label)
                                        Text(line.value, style = MaterialTheme.typography.bodyMedium)
                                    }
                                }
                            }
                            Text("RECENT TRANSACTIONS", style = MaterialTheme.typography.labelLarge)
                            if (ledgerTransactions.isEmpty()) {
                                Text("No saved transactions yet.", style = MaterialTheme.typography.bodySmall)
                            } else {
                                ledgerTransactions.take(10).forEach { entry ->
                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text(entry.kind + if (entry.program.isNotBlank()) " · " + entry.program else "")
                                            Text(entry.currency + " " + entry.amount, style = MaterialTheme.typography.bodyMedium)
                                        }
                                        if (entry.note.isNotBlank()) Text(entry.note, style = MaterialTheme.typography.bodySmall)
                                        if (entry.createdAt.isNotBlank()) Text(entry.createdAt, style = MaterialTheme.typography.labelSmall)
                                    }
                                    HorizontalDivider()
                                }
                            }
                            OutlinedTextField(
                                value = ledgerAmount, onValueChange = { ledgerAmount = it },
                                label = { Text("Amount") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = ledgerCurrency, onValueChange = { ledgerCurrency = it },
                                label = { Text("Currency (e.g. USD, PHP)") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = ledgerProgram, onValueChange = { ledgerProgram = it },
                                label = { Text("Program (optional)") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = ledgerNote, onValueChange = { ledgerNote = it },
                                label = { Text("Note (optional)") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = { recordTransaction("income") },
                                    enabled = connected && !busy,
                                    modifier = Modifier.weight(1f)
                                ) { Text("Record income") }
                                OutlinedButton(
                                    onClick = { recordTransaction("expense") },
                                    enabled = connected && !busy,
                                    modifier = Modifier.weight(1f)
                                ) { Text("Record expense") }
                            }
                        }
                    }
                }

                }
                if (activeSection == "Reports") {
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("REPORTS & EXPORTS", style = MaterialTheme.typography.titleMedium)
                                Text("Review saved report drafts before submission. Open a draft to preview it and export Markdown, HTML, JSON, or PDF. BugHunterAI never submits reports automatically.",
                                    style = MaterialTheme.typography.bodySmall)
                                Text("Saved report files: " + reports.size, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    if (reports.isEmpty()) {
                        item { Text("No saved reports yet. Run a local assessment or approved scope recon to create a draft.") }
                    } else {
                        items(reports) { file ->
                            Card {
                                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(file.path, style = MaterialTheme.typography.titleSmall)
                                    Text(
                                        if (file.path.startsWith("/")) {
                                            file.size.toString() + " bytes · stored outside the app-readable workspace"
                                        } else {
                                            file.size.toString() + " bytes"
                                        },
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                    Button(
                                        onClick = { openWorkspaceFile(file.path) },
                                        enabled = connected && !busy && !file.path.startsWith("/"),
                                        modifier = Modifier.fillMaxWidth()
                                    ) { Text(if (file.path.startsWith("/")) "Not available in app" else "Open / export draft") }
                                }
                            }
                        }
                    }
                }
                if (activeSection == "Findings") {
                val findingQuery = findingSearchQuery.trim()
                val filteredLocalFindings = localAssessmentFindings.filter { finding ->
                    findingQuery.isBlank() ||
                        listOf(finding.category, finding.path, finding.priority, finding.status, finding.snippet, finding.guidance, finding.trace, finding.verificationStatus, finding.verificationNote, finding.line.toString(), finding.risk.toString())
                            .any { it.contains(findingQuery, ignoreCase = true) }
                }
                val filteredAuditCandidates = auditCandidates.filter { finding ->
                    findingQuery.isBlank() ||
                        listOf(finding.category, finding.file, finding.priority, finding.confidence, finding.function, finding.trace, finding.line.toString(), finding.risk.toString())
                            .any { it.contains(findingQuery, ignoreCase = true) }
                }
                val visibleLocalFindings = if (showAllLocalFindings) filteredLocalFindings else filteredLocalFindings.take(50)
                item {
                    Text("LATEST LOCAL ASSESSMENT", style = MaterialTheme.typography.titleMedium)
                    Text(localAssessmentFindings.size.toString() + " static candidates · P1 review: " +
                        localAssessmentFindings.count { it.priority == "P1_REVIEW" } +
                        " · P2 review: " + localAssessmentFindings.count { it.priority == "P2_REVIEW" } +
                        " · P3 review: " + localAssessmentFindings.count { it.priority == "P3_REVIEW" } +
                        ". All are unconfirmed and require manual review.",
                        style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = findingSearchQuery,
                        onValueChange = { findingSearchQuery = it },
                        label = { Text("Search findings") },
                        placeholder = { Text("Type, file, priority, evidence…") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        trailingIcon = {
                            if (findingSearchQuery.isNotBlank()) {
                                TextButton(onClick = { findingSearchQuery = "" }) { Text("Clear") }
                            }
                        }
                    )
                    Text(
                        "Showing " + filteredLocalFindings.size + " of " + localAssessmentFindings.size +
                            " assessment findings · " + filteredAuditCandidates.size + " of " + auditCandidates.size + " audit candidates match",
                        style = MaterialTheme.typography.bodySmall
                    )
                    if (filteredLocalFindings.size > 50) {
                        OutlinedButton(onClick = { showAllLocalFindings = !showAllLocalFindings }) {
                            Text(if (showAllLocalFindings) "Show top 50 only" else "Show all " + filteredLocalFindings.size + " matches")
                        }
                    }
                }
                if (filteredLocalFindings.isEmpty()) {
                    item { Text("No local assessment findings loaded yet. Run an assessment and refresh.") }
                } else {
                    items(visibleLocalFindings) { finding ->
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Text(finding.category, style = MaterialTheme.typography.titleSmall)
                                Text(finding.path + ":" + finding.line)
                                Text(finding.priority + " · Review score " + finding.risk + " · " + finding.status,
                                    style = MaterialTheme.typography.bodySmall)
                                if (finding.snippet.isNotBlank()) Text(finding.snippet, style = MaterialTheme.typography.bodySmall)
                                Text("Safe verification: " + finding.verificationStatus,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (finding.verificationStatus == "STATICALLY_REPRODUCED" || finding.verificationStatus == "SOURCE_LINE_PRESENT") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                                if (finding.verificationNote.isNotBlank()) Text(finding.verificationNote, style = MaterialTheme.typography.bodySmall)
                                if (finding.trace.isNotBlank()) Text("Data flow: " + finding.trace, style = MaterialTheme.typography.bodySmall)
                                if (finding.guidance.isNotBlank()) Text(finding.guidance, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                item {
                    Text("STATIC AUDIT CANDIDATES", style = MaterialTheme.typography.titleMedium)
                    Text("Showing up to 100 candidates from the existing source audit. These are unconfirmed leads.",
                        style = MaterialTheme.typography.bodySmall)
                }
                if (auditCandidates.isEmpty()) {
                    item { Text("No audit candidates loaded. Connect to Termux and refresh.") }
                } else {
                    items(filteredAuditCandidates) { finding ->
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Text(finding.category.ifBlank { "Unclassified candidate" }, style = MaterialTheme.typography.titleSmall)
                                Text(finding.file + ":" + finding.line)
                                Text("Risk score: " + finding.risk + " · " + finding.priority + " · Confidence: " + finding.confidence,
                                    style = MaterialTheme.typography.bodySmall)
                                if (finding.function.isNotBlank()) Text("Function: " + finding.function, style = MaterialTheme.typography.bodySmall)
                                if (finding.trace.isNotBlank()) Text(finding.trace, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                item { Text("WORKSPACE FILES", style = MaterialTheme.typography.titleMedium) }
                if (findings.isEmpty()) item { Text("No additional files in findings/.") }
                else items(findings) { file ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = { openWorkspaceFile(file.path) }) { Text(file.path + " · " + file.size + " bytes") }
                        if (file.path.endsWith(".md", ignoreCase = true)) {
                            OutlinedButton(
                                onClick = { runFindingTriage(file.path) },
                                enabled = connected && !busy
                            ) { Text("Run 7-question triage") }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                listOf("hackerone", "bugcrowd", "intigriti", "immunefi").forEach { platform ->
                                    TextButton(
                                        onClick = { generateReportDraft(file.path, platform) },
                                        enabled = connected && !busy
                                    ) { Text(platform.replaceFirstChar { it.uppercase() }) }
                                }
                            }
                        }
                    }
                }
                item {
                    Text("FINDING TRIAGE", style = MaterialTheme.typography.titleMedium)
                    Text(triageStatus, style = MaterialTheme.typography.bodySmall)
                }
                item {
                    Text("REPORT GENERATION", style = MaterialTheme.typography.titleMedium)
                    Text(reportDraftStatus, style = MaterialTheme.typography.bodySmall)
                }

                item { Text("EVIDENCE", style = MaterialTheme.typography.titleMedium) }
                if (evidence.isEmpty()) item { Text("No evidence files in evidence/.") }
                else items(evidence) { file ->
                    TextButton(onClick = { openWorkspaceFile(file.path) }) { Text(file.path + " · " + file.size + " bytes") }
                }

                item { Text("REPORT DRAFTS", style = MaterialTheme.typography.titleMedium) }
                if (reports.isEmpty()) item { Text("No files in reports/ or drafts/.") }
                else items(reports) { file ->
                    TextButton(onClick = { openWorkspaceFile(file.path) }, enabled = !file.path.startsWith("/")) {
                        Text(file.path + " · " + file.size + " bytes")
                    }
                }

                }
                if (activeSection == "Workspace") {
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("YOUR BOUNTY JOB FOLDER", style = MaterialTheme.typography.titleMedium)
                            Text("Use this page after selecting a program. First read the current program policy. Then confirm the exact asset is in scope, save the policy evidence below, and approve that asset. Recon stays locked until the authorization evidence is valid.", style = MaterialTheme.typography.bodySmall)
                            Text("Imported program data helps organize scope, but it is not permission to test. Never approve a target based only on a company name or an automatically discovered subdomain.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("SELECTED PROGRAM PROFILE", style = MaterialTheme.typography.titleMedium)
                            if (selectedProgramProfile.isBlank()) {
                                Text("No imported program profile is available. Select a program from Programs to load its published dataset details.", style = MaterialTheme.typography.bodySmall)
                            } else {
                                Text(selectedProgramProfile, style = MaterialTheme.typography.bodySmall)
                            }
                            Text("Dataset information is reference material, not proof of current authorization. Verify the live policy and record permission separately before approving any target.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("SCOPE", style = MaterialTheme.typography.titleMedium)
                            Text(scopePreview, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                item {
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("STEP 1 · CONFIRM ONE ALLOWED TARGET", style = MaterialTheme.typography.titleMedium)
                            Text("Choose one exact asset from the imported in-scope candidates below, then verify it against the live policy. Imported candidates are not permission to test. The program identifier and scope file are filled from your selection.", style = MaterialTheme.typography.bodySmall)
                            OutlinedTextField(
                                value = targetInput, onValueChange = { targetInput = it },
                                label = { Text("Target host or URL") },
                                modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = scopeFileInput, onValueChange = { scopeFileInput = it },
                                label = { Text("Imported scope file (review before use)") },
                                modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = programIdInput, onValueChange = { programIdInput = it },
                                label = { Text("Program identifier") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = programUrlInput, onValueChange = { programUrlInput = it },
                                label = { Text("Official program URL (HTTPS)") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = policyUrlInput, onValueChange = {
                                    if (it != policyUrlInput) {
                                        policySnapshotInput = ""
                                        authorizationConfirmed = false
                                        policyPreviewStatus = "Policy URL changed. Fetch the current policy again."
                                    }
                                    policyUrlInput = it
                                },
                                label = { Text("Current policy URL (HTTPS)") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            Text("STEP 2 · FETCH THE CURRENT POLICY")
                            Text("BugHunterAI can retrieve the supported public policy page inside the app. Review the fetched text carefully; a successful fetch is not proof that a target is authorized.", style = MaterialTheme.typography.bodySmall)
                            Button(
                                onClick = { fetchPolicyPreview() },
                                enabled = connected && !busy && policyUrlInput.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                            ) { Text(if (busy && policyPreviewStatus.startsWith("Fetching")) "Fetching policy…" else "Fetch current policy inside BugHunterAI") }
                            Text(policyPreviewStatus, style = MaterialTheme.typography.bodySmall)
                            Text("The fetched policy text is shown below for your review. If the page requires login or loads content dynamically, fetch may fail; do not proceed using stale cached data.")
                            OutlinedTextField(
                                value = policySnapshotInput, onValueChange = { policySnapshotInput = it },
                                label = { Text("Fetched current program policy text (review before use)") },
                                modifier = Modifier.fillMaxWidth(), minLines = 4, maxLines = 8
                            )
                            OutlinedTextField(
                                value = authorizedAssetsInput, onValueChange = { authorizedAssetsInput = it },
                                label = { Text("In-scope asset candidates from dataset (review; not authorization)") },
                                modifier = Modifier.fillMaxWidth(), minLines = 2, maxLines = 5
                            )
                            OutlinedTextField(
                                value = excludedAssetsInput, onValueChange = { excludedAssetsInput = it },
                                label = { Text("Out-of-scope asset candidates from dataset (review)") },
                                modifier = Modifier.fillMaxWidth(), minLines = 1, maxLines = 4
                            )
                            Text("STEP 3 · RECORD REVIEWER AND EXPIRY", style = MaterialTheme.typography.titleSmall)
                            Text("These two fields require your real authorization record and reviewer identity; the app will not invent them. Do not guess an expiry date or extend permission beyond the program rules.", style = MaterialTheme.typography.bodySmall)
                            OutlinedTextField(
                                value = authorizationExpiryInput, onValueChange = { authorizationExpiryInput = it },
                                label = { Text("Authorization expiry (include timezone)") },
                                placeholder = { Text("2026-12-01T23:59:00+08:00") },
                                modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            OutlinedTextField(
                                value = reviewerInput, onValueChange = { reviewerInput = it },
                                label = { Text("Reviewed by") }, modifier = Modifier.fillMaxWidth(), singleLine = true
                            )
                            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                                Checkbox(checked = authorizationConfirmed, onCheckedChange = { authorizationConfirmed = it })
                                Text("I verified the current program policy and am authorized to test these exact assets.")
                            }
                            Text("The app stores a policy snapshot and integrity-protected evidence. Scope matching alone never grants permission. When you confirm authorization below, BugHunterAI verifies the exact target and automatically starts its non-intrusive, scope-enforced reconnaissance. No exploit or destructive testing is performed.",
                                style = MaterialTheme.typography.bodySmall)
                            Button(
                                onClick = { approveTarget() },
                                enabled = connected && !busy && authorizationConfirmed &&
                                    targetInput.isNotBlank() && scopeFileInput.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("CONFIRM AUTHORIZATION, APPROVE & START RECON") }
                        }
                    }
                }
                item {
                    Text("APPROVED TARGETS", style = MaterialTheme.typography.titleMedium)
                    if (approvals.isEmpty()) Text("No approval files in targets/approved/.")
                }
                items(approvals) { item ->
                    Card {
                        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(item.target, style = MaterialTheme.typography.titleSmall)
                            Text(item.scopeFile + " · " + item.file, style = MaterialTheme.typography.bodySmall)
                            Text("Authorization evidence: " + item.authorizationStatus,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (item.authorizationStatus == "evidence_valid" || item.authorizationStatus == "verified") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                            if (item.scopePreview.isNotBlank()) {
                                Text(item.scopePreview, style = MaterialTheme.typography.bodySmall)
                            } else {
                                Text("Scope preview unavailable — inspect the scope file before starting.",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                            }
                            Button(
                                onClick = { startEngagement(item.file) },
                                enabled = connected && !busy &&
                                    item.authorizationStatus == "evidence_valid" &&
                                    item.scopePreview.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Start scope recon") }
                            if (item.authorizationStatus != "evidence_valid") {
                                Text(
                                    "Recon is locked until current policy evidence is saved and verified.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }
                }
                if (activeSection == "Dashboard") {
                item {
                    Card {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("ENGAGEMENT STATUS", style = MaterialTheme.typography.titleMedium)
                            Text(engagementStatus, style = MaterialTheme.typography.bodySmall)
                            Text("Runs scope-checked recon, endpoint discovery, risk ranking and a report without a paid AI subscription. Findings are leads, not confirmed vulnerabilities. No automatic report submission.",
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                }
                if (activeSection == "Dashboard") {
                item {
                    Card {
                        Row(Modifier.fillMaxWidth().padding(14.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("TELEGRAM ALERTS")
                            Text(if (telegramConfigured) "Configured" else "Not configured")
                        }
                    }
                }
                }
                if (activeSection == "Settings") {
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("CONNECTION SECURITY", style = MaterialTheme.typography.titleMedium)
                                Text(if (connected) "Connected to 127.0.0.1:8765" else "Disconnected")
                                Text("The API token is encrypted with Android Keystore AES-GCM. It is never included in workspace exports or previews.",
                                    style = MaterialTheme.typography.bodySmall)
                                Text("Install and open the free Termux:Boot companion once. Then use the button below to install BugHunterAI's fixed startup supervisor—no shell command is needed. After reboot, Termux:Boot starts the loopback API and this app reconnects with its saved encrypted token. Android may still delay startup if Termux is force-stopped or battery-restricted.",
                                    style = MaterialTheme.typography.bodySmall)
                                Button(
                                    onClick = {
                                        busy = true
                                        scope.launch {
                                            try {
                                                val response = withContext(Dispatchers.IO) {
                                                    apiPost("/system/boot/install", token, "{}")
                                                }
                                                val result = JSONObject(response)
                                                bootStatus = if (result.optBoolean("already_installed")) {
                                                    "Automatic startup is already installed."
                                                } else {
                                                    "Automatic startup installed at " + result.optString("path")
                                                }
                                            } catch (error: Exception) {
                                                bootStatus = "Could not install automatic startup: " + (error.message ?: "unknown error")
                                            } finally {
                                                busy = false
                                            }
                                        }
                                    },
                                    enabled = connected && !busy,
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Enable Termux:Boot startup") }
                                Text(bootStatus, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("SAFETY CONTROLS", style = MaterialTheme.typography.titleMedium)
                                Text(emergencyStopStatus, style = MaterialTheme.typography.bodySmall)
                                Text("Live target testing and automatic report submission remain disabled. Emergency Stop blocks supported network workflows.",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("INTEGRATIONS & RECOVERY", style = MaterialTheme.typography.titleMedium)
                                Text("Telegram: " + if (telegramConfigured) "configured in Termux" else "not configured")
                                Text("Export includes redacted findings, evidence, reports, drafts, and assessment history. API tokens, Telegram credentials, and authorization vault records are deliberately excluded.",
                                    style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = { createBackupLauncher.launch("BugHunterAI-backup.zip") }, enabled = connected && !busy) {
                                        Text("Export Backup")
                                    }
                                    OutlinedButton(onClick = { restoreBackupLauncher.launch(arrayOf("application/zip")) }, enabled = connected && !busy) {
                                        Text("Restore Backup")
                                    }
                                }
                                Text(backupStatus, style = MaterialTheme.typography.bodySmall)
                                Text("Restore never overwrites existing files. Conflicting files are skipped; refresh the workspace after restore.",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                    item {
                        OutlinedButton(onClick = { refresh() }, enabled = !busy) { Text("Refresh connection and diagnostics") }
                    }
                }
                if (activeSection == "Verification") {
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("SOURCE AUDIT", style = MaterialTheme.typography.titleMedium)
                                Text(auditSummary, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("VERIFICATION STATUS", style = MaterialTheme.typography.titleMedium)
                                Text(verificationSummary, style = MaterialTheme.typography.bodySmall)
                                Text("These counts describe local verification records only. NOT_TESTED means no check has been recorded; a static-analysis candidate is not a confirmed vulnerability. Do not treat this screen as permission to test a live target.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                    item {
                        Card {
                            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("LOCAL ASSESSMENT CONTROL", style = MaterialTheme.typography.titleMedium)
                                Text(assessmentStatus, style = MaterialTheme.typography.bodySmall)
                                Text(
                                    "This scans files stored locally in your Termux project only. It does not test a bounty program or confirm a vulnerability on a live target. Selecting a program here is only a label; this local scan does not verify its policy or permission.",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Text("Latest run findings loaded: " + localAssessmentFindings.size)
                                Text(
                                    "Latest run verification: " +
                                        localAssessmentFindings.count { it.verificationStatus == "STATICALLY_REPRODUCED" } + " static patterns reproduced · " +
                                        localAssessmentFindings.count { it.verificationStatus == "NOT_REPRODUCED" } + " not reproduced · " +
                                        localAssessmentFindings.count { it.verificationStatus == "UNVERIFIED" } + " unverified · " +
                                        localAssessmentFindings.count { it.verificationStatus == "STOPPED" } + " stopped",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Text(
                                    "A reproduced static pattern only confirms that the source still matches a rule. It does not prove the issue is exploitable, affect a live service, or qualify for a bounty.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                                OutlinedButton(
                                    onClick = { activeSection = "Findings" },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Review assessment findings") }
                                Button(
                                    onClick = { startAssessment() },
                                    enabled = connected && !busy && !assessmentRunning,
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Start Local Source Assessment") }
                                OutlinedButton(
                                    onClick = { stopAssessment() },
                                    enabled = connected && assessmentRunning,
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Stop Local Assessment") }
                                TextButton(
                                    onClick = { activeSection = "Dashboard" },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Open Dashboard") }
                            }
                        }
                    }
                    item {
                        Text("RECENT ASSESSMENT HISTORY", style = MaterialTheme.typography.titleMedium)
                        Text("Completed and interrupted local runs are retained in the workspace.", style = MaterialTheme.typography.bodySmall)
                    }
                    if (assessmentHistory.isEmpty()) {
                        item { Text("No saved assessment history yet.") }
                    } else {
                        items(assessmentHistory) { entry ->
                            Card {
                                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(entry.status.uppercase() + " · " + entry.phase, style = MaterialTheme.typography.titleSmall)
                                    Text("Run: " + entry.id.take(12) + " · Created: " + entry.createdAt)
                                    if (entry.finishedAt > 0) Text("Finished: " + entry.finishedAt)
                                    if (entry.report.isNotBlank()) {
                                        Text("Report: " + entry.report, style = MaterialTheme.typography.bodySmall)
                                        val reportMarker = "/.bughunter-assessments/"
                                        val reportRelative = if (entry.report.contains(reportMarker)) {
                                            ".bughunter-assessments/" + entry.report.substringAfter(reportMarker)
                                        } else ""
                                        if (reportRelative.isNotBlank()) {
                                            TextButton(
                                                onClick = { openWorkspaceFile(reportRelative) },
                                                enabled = !busy
                                            ) { Text("Open assessment report draft") }
                                        }
                                    }
                                    if (entry.stopReason.isNotBlank()) Text(entry.stopReason, style = MaterialTheme.typography.bodySmall)
                                    if (entry.error.isNotBlank()) Text(entry.error, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
                item {
                    Text(
                        "Safety: the companion connects only to 127.0.0.1. It does not run scans, exploit targets, or submit reports. Configure Telegram with cbh telegram-setup in Termux.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                }
            }
        if (openedFileTitle != null) {
            AlertDialog(
                onDismissRequest = { openedFileTitle = null; openedFileContent = "" },
                title = { Text(openedFileTitle ?: "Workspace artifact") },
                text = {
                    Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState())) {
                        Text(openedFileContent, style = MaterialTheme.typography.bodySmall)
                        if (exportStatus.isNotBlank()) Text(exportStatus, style = MaterialTheme.typography.bodySmall)
                    }
                },
                confirmButton = {
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (openedFileTitle?.let {
                            it.startsWith("reports/") || it.startsWith("drafts/") ||
                                (it.startsWith(".bughunter-assessments/") && it.endsWith("/report-draft.md"))
                        } == true) {
                            listOf("markdown", "html", "json", "pdf").forEach { format ->
                                TextButton(onClick = {
                                    exportPath = openedFileTitle ?: ""
                                    exportFormat = format
                                    val stem = (openedFileTitle ?: "report").substringAfterLast("/").substringBeforeLast(".")
                                    exportReportLauncher.launch(stem + "." + if (format == "markdown") "md" else format)
                                }, enabled = connected && !busy) { Text(format.uppercase()) }
                            }
                        }
                        TextButton(onClick = { openedFileTitle = null; openedFileContent = ""; exportStatus = "" }) { Text("Close") }
                    }
                }
            )
        }
        selectedOpportunity?.let { selected ->
            AlertDialog(
                onDismissRequest = { selectedOpportunity = null; selectedOpportunityKey = "" },
                title = { Text(selected.name) },
                text = {
                    Column(Modifier.heightIn(max = 440.dp).verticalScroll(rememberScrollState())) {
                        Text(selected.platform + " · " + selected.handle)
                        if (selected.url.isNotBlank()) Text(selected.url)
                        Spacer(Modifier.height(8.dp))
                        Text(selected.details, style = MaterialTheme.typography.bodySmall)
                        Spacer(Modifier.height(8.dp))
                        Text(status, style = MaterialTheme.typography.bodySmall)
                    }
                },
                confirmButton = {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        // A full-width primary action avoids the tiny, crowded confirm
                        // target that previously made selection appear unresponsive.
                        Button(
                            onClick = {
                                if (busy) return@Button
                                if (token.isBlank()) {
                                    status = "No saved Termux connection token. Reconnect to Termux before importing scope."
                                    return@Button
                                }
                                busy = true
                                status = "Selection tapped. Connecting to Termux to import " + selected.name + "…"
                                scope.launch {
                                    var fetchPolicyAfterImport = false
                                    try {
                                        val requestBody = JSONObject()
                                            .put("platform", selected.platform)
                                            .put("handle", selected.handle)
                                            .toString()
                                        val response = withContext(Dispatchers.IO) {
                                            apiPost("/program/select", token, requestBody, 70000)
                                        }
                                        val result = JSONObject(response)
                                        if (!result.optBoolean("selected")) {
                                            throw IllegalStateException("Termux did not confirm program selection.")
                                        }
                                        val workspacePayload = withContext(Dispatchers.IO) {
                                            apiCall("/workspace", token)
                                        }
                                        val workspaceScope = JSONObject(workspacePayload).optJSONObject("scope")
                                            ?: throw IllegalStateException("Workspace did not return scope status.")
                                        if (!workspaceScope.optBoolean("exists")) {
                                            throw IllegalStateException("Termux completed selection but Workspace cannot see scope.md.")
                                        }
                                        val importedPreview = workspaceScope.optString("preview")
                                        if (importedPreview.isBlank()) {
                                            throw IllegalStateException("Workspace found scope.md but returned an empty preview.")
                                        }
                                        val summary = result.optJSONObject("summary") ?: JSONObject()
                                        val inRules = summary.optInt("in_rules")
                                        val outRules = summary.optInt("out_rules")
                                        val review = summary.optInt("review")
                                        scopePreview = importedPreview
                                        val importedProgramName = result.optString("program", selected.name) +
                                            " (" + result.optString("platform", selected.platform) + ")"
                                        // Every selection refreshes the policy snapshot. A cached scope
                                        // import is reference data only and must not carry old authorization.
                                        if (selectedProgramName != importedProgramName) {
                                            targetInput = ""
                                            authorizedAssetsInput = ""
                                            excludedAssetsInput = ""
                                            authorizationExpiryInput = ""
                                            reviewerInput = ""
                                        }
                                        policySnapshotInput = ""
                                        authorizationConfirmed = false
                                        policyUrlInput = selected.url
                                        fetchPolicyAfterImport = selected.url.isNotBlank()
                                        policyPreviewStatus = if (fetchPolicyAfterImport) {
                                            "Scope imported. Loading the program page for policy review; imported assets are candidates only, not authorization."
                                        } else {
                                            "Program imported, but no official URL was supplied. Add the official policy URL before authorization."
                                        }
                                        selectedProgramName = importedProgramName
                                        selectedProgramProfile = buildString {
                                            append("Program: ").append(result.optString("program", selected.name)).append("\n")
                                            append("Platform: ").append(result.optString("platform", selected.platform)).append("\n")
                                            append("Handle: ").append(result.optString("handle", selected.handle)).append("\n")
                                            append("Official listing: ").append(selected.url.ifBlank { "Not supplied by the cached dataset" }).append("\n")
                                            append("Dataset source: ").append(result.optString("source", "Unknown")).append("\n")
                                            append("Submission state: ").append(result.optString("submission_state").ifBlank { "Not specified" }).append("\n")
                                            append("Scope rules: ").append(inRules).append(" in-scope · ").append(outRules).append(" excluded · ").append(review).append(" needs review")
                                        }
                                        // Carry the imported program context into the authorization
                                        // form so the operator does not have to retype known fields.
                                        scopeFileInput = result.optString("scope_file", "scope.md")
                                        programIdInput = selected.platform + ":" + selected.handle
                                        if (selected.url.isNotBlank()) programUrlInput = selected.url
                                        val inCandidates = result.optJSONArray("assets_in_scope_candidates")
                                        val outCandidates = result.optJSONArray("assets_out_of_scope_candidates")
                                        authorizedAssetsInput = if (inCandidates != null) {
                                            (0 until inCandidates.length()).map { inCandidates.optString(it) }
                                                .filter { it.isNotBlank() }.distinct().joinToString("\n")
                                        } else ""
                                        excludedAssetsInput = if (outCandidates != null) {
                                            (0 until outCandidates.length()).map { outCandidates.optString(it) }
                                                .filter { it.isNotBlank() }.distinct().joinToString("\n")
                                        } else ""
                                        targetInput = ""
                                        authorizationExpiryInput = ""
                                        reviewerInput = ""
                                        // The program listing is only a starting point for policy review.
                                        // Imported assets remain candidates, never proof of authorization.
                                        policyUrlInput = selected.url
                                        activeSection = "Workspace"
                                        selectedOpportunity = null
                                        selectedOpportunityKey = ""
                                        status = if (inRules > 0) {
                                            "Scope " + result.optString("action", "imported") +
                                                " automatically: " + inRules + " in-scope rule(s), " +
                                                outRules + " exclusions, " + review +
                                                " item(s) flagged for review. Verify the policy before any testing; live testing remains blocked."
                                        } else {
                                            "Program selected, but no usable in-scope host rules were imported. Default-deny protection remains active."
                                        }
                                    } catch (error: Exception) {
                                        status = "Program selection failed: " + (error.message ?: "unknown error")
                                    } finally {
                                        busy = false
                                    }
                                    if (fetchPolicyAfterImport) {
                                        fetchPolicyPreview()
                                    }
                                }
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (busy) "Importing scope…" else "SELECT PROGRAM, IMPORT SCOPE & FETCH POLICY")
                        }
                        OutlinedButton(
                            onClick = { selectedOpportunity = null; selectedOpportunityKey = "" },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Close") }
                        Text(
                            status,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (status.startsWith("Program selection failed") || status.startsWith("No saved"))
                                MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            )
        }
    }
}
