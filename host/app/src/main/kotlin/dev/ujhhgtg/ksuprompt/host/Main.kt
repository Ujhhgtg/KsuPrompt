package dev.ujhhgtg.ksuprompt.host

import android.app.ActivityThread
import android.content.Context
import android.ddm.DdmHandleAppName
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.ServiceManager
import android.system.Os
import android.util.Log
import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Paths
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import kotlin.system.exitProcess

/**
 * Standalone `app_process` host daemon for KsuPrompt (patterned after Vector/LSPosed's daemon).
 */
object Main {
    private const val TAG = "KsuPromptHost"
    private const val DEFAULT_DATA_DIR = "/data/adb/ksuprompt"

    @JvmStatic
    fun main(args: Array<String>) {
        Thread.setDefaultUncaughtExceptionHandler { _, t ->
            Log.e(TAG, "Uncaught exception in KsuPromptHost", t)
            exitProcess(1)
        }

        val tokenFile = parseArg(args, "--token-file") ?: "$DEFAULT_DATA_DIR/runtime_token"
        val lockFile = parseArg(args, "--lock-file") ?: "${File(tokenFile).parent ?: DEFAULT_DATA_DIR}/host.lock"

        lateinit var client: SupervisorClient
        lateinit var bridge: BridgeService
        val notifications = NotificationController(
            onActionClicked = { token -> client.sendActionClicked(token) },
            onPromptDismissed = { token -> client.sendPromptDismissed(token) },
            onSaveSettings = { draft -> client.saveSettings(draft) },
            onAllowLivePromotion = { uid -> bridge.allowLivePromotion(uid) },
        )

        if (!acquireHostLock(lockFile, notifications)) {
            Log.i(TAG, "Another ksuprompt-host instance already holds $lockFile; exiting")
            exitProcess(0)
        }

        Process.setThreadPriority(Process.THREAD_PRIORITY_FOREGROUND)
        @Suppress("DEPRECATION")
        Looper.prepareMainLooper()
        val mainHandler = Handler(Looper.getMainLooper())

        client = SupervisorClient(
            tokenFilePath = tokenFile,
            notifications = notifications,
            onShutdownRequested = { exitProcess(0) },
        )

        bridge = BridgeService(mainHandler) { ready ->
            notifications.onSystemContextChanged(ready)
            client.notifySystemContextReady(ready)
        }

        // Initialize minimal Android system runtime in this app_process while euid == 0.
        ActivityThread.systemMain()
        DdmHandleAppName.setAppName("ksuprompt-host", 0)

        waitForSystemService("package")
        waitForSystemService(Context.ACTIVITY_SERVICE)
        waitForSystemService(Context.NOTIFICATION_SERVICE)
        waitForSystemService(Context.USER_SERVICE)

        FakeContext.applyNotificationWorkaround()

        // Start IPC client to supervisor, then run initial activity-bridge handshake on the
        // main thread (which switches main-thread euid to 0 for the handshake and then to 1000).
        client.start()
        bridge.startOnMainThread()

        Log.i(TAG, "KsuPromptHost entering main Looper (pid=${Process.myPid()})")
        Looper.loop()
    }

    private fun acquireHostLock(
        lockFilePath: String,
        notifications: NotificationController,
    ): Boolean {
        val path = Paths.get(lockFilePath)
        runCatching { path.parent?.toFile()?.mkdirs() }
        val perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        val deadline = System.currentTimeMillis() + 3000L

        while (true) {
            val channel = runCatching {
                FileChannel.open(
                    path,
                    setOf(StandardOpenOption.CREATE, StandardOpenOption.WRITE),
                    perms,
                )
            }.getOrNull() ?: return false

            val lock = runCatching { channel.tryLock() }.getOrNull()
            if (lock?.isValid == true) {
                runCatching {
                    channel.truncate(0)
                    channel.write(ByteBuffer.wrap("${Process.myPid()}\n".toByteArray(Charsets.UTF_8)))
                    channel.force(false)
                }
                Runtime.getRuntime().addShutdownHook(
                    Thread(
                        {
                            runCatching { notifications.cancelAllPrompts() }
                            runCatching { lock.release() }
                            runCatching { channel.close() }
                        },
                        "ksuprompt-shutdown",
                    )
                )
                return true
            }

            runCatching { channel.close() }
            if (System.currentTimeMillis() >= deadline) {
                return false
            }
            Thread.sleep(100)
        }
    }

    private fun parseArg(args: Array<String>, flag: String): String? {
        var i = 0
        while (i < args.size) {
            if (args[i] == flag && i + 1 < args.size) {
                return args[i + 1]
            }
            i++
        }
        return null
    }

    private fun waitForSystemService(name: String) {
        while (ServiceManager.getService(name) == null) {
            Log.i(TAG, "Waiting for system service '$name'...")
            Thread.sleep(1000)
        }
    }
}
