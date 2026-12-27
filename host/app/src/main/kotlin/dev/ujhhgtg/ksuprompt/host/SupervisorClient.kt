package dev.ujhhgtg.ksuprompt.host

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.system.Os
import android.util.Log
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

/**
 * Framed JSON client over abstract Unix socket `\0ksuprompt_ipc_v1` connecting
 * `ksuprompt-host` to the root `ksupromptd` supervisor.
 */
class SupervisorClient(
    private val tokenFilePath: String,
    private val notifications: NotificationController,
    private val onShutdownRequested: () -> Unit,
) {
    companion object {
        private const val TAG = "KsuPromptIpc"
        private const val SOCKET_NAME = "ksuprompt_ipc_v1"
        private const val PROTOCOL_VERSION = 3
        private const val MAX_FRAME_LEN = 256 * 1024
    }

    private val running = AtomicBoolean(true)
    private val writeLock = Any()
    private val queryExecutor = Executors.newCachedThreadPool { r ->
        Thread(r, "ksuprompt-query").apply { isDaemon = true }
    }

    @Volatile
    private var activeOut: DataOutputStream? = null

    @Volatile
    private var activeSocket: LocalSocket? = null

    fun start() {
        Thread({ loop() }, "ksuprompt-ipc").apply {
            isDaemon = false
            start()
        }
    }

    fun notifySystemContextReady(ready: Boolean) {
        sendJson(
            JSONObject().apply {
                put("type", "system_context_ready")
                put("ready", ready)
            }
        )
    }

    fun sendActionClicked(actionToken: String) {
        sendJson(
            JSONObject().apply {
                put("type", "action_clicked")
                put("action_token", actionToken)
            }
        )
    }

    fun sendPromptDismissed(actionToken: String) {
        sendJson(
            JSONObject().apply {
                put("type", "prompt_dismissed")
                put("action_token", actionToken)
            }
        )
    }

    fun saveSettings(draft: SettingsDraft) {
        val settings = JSONObject()
        for (item in Setting.entries) settings.put(item.key, draft[item])
        sendJson(JSONObject().put("type", "save_settings").put("settings", settings))
    }

    private fun sendJson(obj: JSONObject) {
        val bytes = obj.toString().toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_FRAME_LEN) {
            Log.e(TAG, "Outbound frame too large: ${bytes.size}")
            return
        }
        synchronized(writeLock) {
            val out = activeOut ?: return
            runCatching {
                out.writeInt(bytes.size)
                out.write(bytes)
                out.flush()
            }.onFailure {
                Log.w(TAG, "IPC write failed: ${it.message}")
                runCatching { activeSocket?.close() }
            }
        }
    }

    private fun readRuntimeToken(): String? {
        // Temporarily re-elevate euid to 0 (real/saved uid is 0) to read root-only token file,
        // then immediately return to euid 1000 (`SYSTEM_UID`).
        return try {
            runCatching { Os.seteuid(0) }
            val f = File(tokenFilePath)
            if (f.isFile) f.readText(Charsets.UTF_8).trim().ifEmpty { null } else null
        } catch (t: Throwable) {
            Log.w(TAG, "Failed reading runtime token: ${t.message}")
            null
        } finally {
            runCatching { Os.seteuid(1000) }
        }
    }

    private fun loop() {
        while (running.get()) {
            val token = readRuntimeToken()
            if (token == null) {
                Thread.sleep(500)
                continue
            }

            val sock = LocalSocket()
            try {
                sock.connect(LocalSocketAddress(SOCKET_NAME, LocalSocketAddress.Namespace.ABSTRACT))
                val input = DataInputStream(sock.inputStream)
                val output = DataOutputStream(sock.outputStream)
                synchronized(writeLock) {
                    activeSocket = sock
                    activeOut = output
                }

                sendJson(
                    JSONObject().apply {
                        put("type", "hello")
                        put("token", token)
                        put("protocol_version", PROTOCOL_VERSION)
                        put("system_context_ready", SystemContext.isReady)
                    }
                )
                Log.i(TAG, "Connected to ksupromptd")

                while (running.get()) {
                    val len = try {
                        input.readInt()
                    } catch (_: EOFException) {
                        break
                    }
                    if (len <= 0 || len > MAX_FRAME_LEN) {
                        Log.e(TAG, "Invalid frame length from supervisor: $len")
                        break
                    }
                    val buf = ByteArray(len)
                    input.readFully(buf)
                    val msg = JSONObject(String(buf, Charsets.UTF_8))
                    handleSupervisorMessage(msg)
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Supervisor connection ended: ${t.message}")
            } finally {
                synchronized(writeLock) {
                    activeOut = null
                    activeSocket = null
                }
                runCatching { sock.close() }
            }

            if (running.get()) {
                Thread.sleep(1000)
            }
        }
    }

    private fun handleSupervisorMessage(msg: JSONObject) {
        when (val type = msg.optString("type")) {
            "auth_ok" -> {
                Log.i(TAG, "Authenticated with ksupromptd (proto=${msg.optInt("protocol_version")})")
                if (SystemContext.isReady) {
                    notifySystemContextReady(true)
                }
            }
            "query_uid" -> {
                val reqId = msg.getLong("req_id")
                val uid = msg.getInt("uid")
                queryExecutor.execute {
                    val reply = runCatching {
                        PackageInspector.queryUidJson(reqId, uid)
                    }.getOrElse {
                        Log.e(TAG, "query_uid($uid) failed", it)
                        JSONObject().apply {
                            put("type", "uid_info")
                            put("req_id", reqId)
                            put("uid", uid)
                            put("user_id", uid / 100_000)
                            put("user_name", JSONObject.NULL)
                            put("primary_package", JSONObject.NULL)
                            put("packages", org.json.JSONArray())
                        }
                    }
                    sendJson(reply)
                }
            }
            "show_settings" -> {
                val settings = msg.getJSONObject("settings")
                notifications.openSettings(SettingsDraft(Setting.entries.associateWith { settings.getBoolean(it.key) }))
            }
            "settings_saved" -> notifications.settingsSaved(msg.getBoolean("success"))
            "show_root_toast" -> {
                val uid = msg.getInt("uid")
                queryExecutor.execute {
                    val label = runCatching { PackageInspector.toastLabel(uid) }.getOrDefault("UID $uid")
                    notifications.showToast(Strings.rootToast(label))
                }
            }
            "post_prompt" -> {
                val pkgsJson = msg.optJSONArray("package_names")
                val pkgList = buildList {
                    if (pkgsJson != null) {
                        for (i in 0 until pkgsJson.length()) {
                            add(pkgsJson.getString(i))
                        }
                    }
                }
                val userName = if (msg.isNull("user_name")) null else msg.optString("user_name")
                notifications.postPrompt(
                    preferLive = msg.getBoolean("prefer_live"),
                    promptId = msg.getLong("prompt_id"),
                    uid = msg.getInt("uid"),
                    userId = msg.getInt("user_id"),
                    userName = userName,
                    primaryLabel = msg.optString("primary_label"),
                    primaryPackage = msg.getString("primary_package"),
                    packageNames = pkgList,
                    allowOnlyAction = msg.getString("allow_only_action"),
                    allowRestartAction = msg.getString("allow_restart_action"),
                    ignoreAction = msg.getString("ignore_action"),
                    deleteAction = msg.getString("delete_action"),
                )
            }
            "update_prompt_status" -> {
                val statusObj = msg.getJSONObject("status")
                val statusKind = statusObj.getString("kind")
                val statusDetail = when {
                    statusObj.has("reason") && !statusObj.isNull("reason") -> statusObj.optString("reason")
                    statusObj.has("error") && !statusObj.isNull("error") -> statusObj.optString("error")
                    else -> null
                }
                notifications.updatePromptStatus(
                    promptId = msg.getLong("prompt_id"),
                    userId = msg.getInt("user_id"),
                    displayName = msg.getString("display_name"),
                    sharedPkgCount = msg.optInt("shared_pkg_count", 1),
                    statusKind = statusKind,
                    statusDetail = statusDetail,
                    autoCancelMs = msg.optLong("auto_cancel_ms", 5000L),
                )
            }
            "cancel_prompt" -> {
                notifications.cancelPrompt(
                    promptId = msg.getLong("prompt_id"),
                    userId = msg.getInt("user_id"),
                )
            }
            "cancel_all_prompts" -> {
                notifications.cancelAllPrompts()
            }
            "shutdown" -> {
                Log.i(TAG, "Received shutdown command from supervisor")
                running.set(false)
                notifications.cancelAllPrompts()
                onShutdownRequested()
            }
            else -> Log.w(TAG, "Unknown message type from supervisor: $type")
        }
    }
}
