package dev.ujhhgtg.ksuprompt.host

import android.app.IApplicationThread
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.Process
import android.os.ServiceManager
import android.system.Os
import android.util.Log

/**
 * Fetches `system_server`'s `IApplicationThread` over `"activity"` Binder using our
 * `ksuprompt-zygisk` `Binder.execTransact` bridge hook.
 *
 * CRITICAL: All `Os.seteuid(0)` -> `activity.transact(_KSP)` -> `Os.seteuid(1000)` calls
 * MUST execute on the main thread (process TGID leader), because Android Bionic's `seteuid()`
 * only modifies the calling thread's euid and Linux `binder.c` reads `task_euid(proc->tsk)`
 * (the main thread) for `Binder.getCallingUid()` (matching VectorDaemon.sendToBridge).
 */
class BridgeService(
    private val mainHandler: Handler,
    private val onContextUpdated: (Boolean) -> Unit,
) {
    companion object {
        private const val TAG = "KsuPromptBridge"
        private const val RENDEZVOUS_SERVICE = "activity"
        const val INTERFACE_TOKEN = "dev.ujhhgtg.ksuprompt.ISystemBridge"
        const val TX_GET_SYSTEM_CONTEXT: Int =
            ('_'.code shl 24) or ('K'.code shl 16) or ('S'.code shl 8) or 'P'.code
    }

    // Keep strong references to the BinderProxies whose DeathRecipients are active so ART
    // never collects them and silently drops death notifications (Vector2 #1034).
    @Volatile
    private var linkedActivityBinder: IBinder? = null

    @Volatile
    private var linkedAppThreadBinder: IBinder? = null

    private val retryRunnable = Runnable { attemptHandshakeOnMainThread() }

    private val deathRecipient: IBinder.DeathRecipient = object : IBinder.DeathRecipient {
        override fun binderDied() {
            Log.w(TAG, "system_server binder died; clearing caches and scheduling handshake")
            synchronized(this@BridgeService) {
                runCatching { linkedActivityBinder?.unlinkToDeath(this, 0) }
                runCatching { linkedAppThreadBinder?.unlinkToDeath(this, 0) }
                linkedActivityBinder = null
                linkedAppThreadBinder = null
            }
            SystemContext.appThread = null
            SystemContext.activityToken = null
            SystemServices.invalidateAllAndClearFrameworkCaches()
            onContextUpdated(false)
            mainHandler.removeCallbacks(retryRunnable)
            mainHandler.postDelayed(retryRunnable, 1000L)
        }
    }

    fun startOnMainThread() {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "BridgeService.startOnMainThread() MUST run on the main thread"
        }
        attemptHandshakeOnMainThread()
    }

    private fun attemptHandshakeOnMainThread() {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "attemptHandshakeOnMainThread() MUST run on the main thread"
        }
        if (SystemContext.isReady) return

        val acquired = tryAcquireSystemContextOnMainThread()
        if (acquired) {
            onContextUpdated(true)
        } else {
            mainHandler.removeCallbacks(retryRunnable)
            mainHandler.postDelayed(retryRunnable, 2000L)
        }
    }

    private fun tryAcquireSystemContextOnMainThread(): Boolean {
        try {
            @Suppress("DEPRECATION")
            runCatching { Os.seteuid(0) }

            val activity = ServiceManager.getService(RENDEZVOUS_SERVICE)
            if (activity == null) {
                Log.w(TAG, "ServiceManager.getService('$RENDEZVOUS_SERVICE') returned null")
                return false
            }
            if (!activity.pingBinder()) {
                Log.w(TAG, "'$RENDEZVOUS_SERVICE' pingBinder() returned false")
                return false
            }

            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            try {
                data.writeInterfaceToken(INTERFACE_TOKEN)
                val ok = activity.transact(TX_GET_SYSTEM_CONTEXT, data, reply, 0)
                if (!ok) {
                    Log.w(TAG, "activity.transact(_KSP) returned false (ksuprompt-zygisk not loaded yet?)")
                    return false
                }
                reply.readException()
                val appThreadBinder = reply.readStrongBinder()
                if (appThreadBinder == null) {
                    Log.w(TAG, "activity bridge replied with null appThreadBinder")
                    return false
                }
                val activityToken = reply.readStrongBinder()
                val sysServerPid = reply.readInt()

                val appThread = IApplicationThread.Stub.asInterface(appThreadBinder)
                synchronized(this) {
                    runCatching { linkedActivityBinder?.unlinkToDeath(deathRecipient, 0) }
                    runCatching { linkedAppThreadBinder?.unlinkToDeath(deathRecipient, 0) }
                    linkedActivityBinder = activity
                    linkedAppThreadBinder = appThreadBinder
                    runCatching { activity.linkToDeath(deathRecipient, 0) }
                    runCatching { appThreadBinder.linkToDeath(deathRecipient, 0) }
                }
                SystemContext.appThread = appThread
                SystemContext.activityToken = activityToken
                Log.i(TAG, "Acquired system_server IApplicationThread via activity bridge (pid=$sysServerPid)")
                return true
            } finally {
                data.recycle()
                reply.recycle()
            }
        } catch (t: Throwable) {
            Log.w(TAG, "activity bridge handshake failed: ${t.message}")
            return false
        } finally {
            @Suppress("DEPRECATION")
            runCatching { Os.seteuid(Process.SYSTEM_UID) }
        }
    }
}
