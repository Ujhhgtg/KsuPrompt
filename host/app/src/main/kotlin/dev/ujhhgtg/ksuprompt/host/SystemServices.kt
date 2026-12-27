package dev.ujhhgtg.ksuprompt.host

import android.app.ActivityManager
import android.app.ActivityThread
import android.app.IActivityManager
import android.app.IApplicationThread
import android.app.INotificationManager
import android.content.Context
import android.content.pm.IPackageManager
import android.os.IBinder
import android.os.IUserManager
import android.os.RemoteException
import android.os.ServiceManager
import android.util.Log
import kotlin.properties.ReadOnlyProperty
import kotlin.reflect.KProperty

/**
 * Lazy cached Android system service delegate with automatic DeathRecipient invalidation
 * (patterned after Vector/LSPosed's SystemService).
 */
class SystemService<T>(
    private val name: String,
    private val asInterface: (IBinder) -> T,
) : ReadOnlyProperty<Any?, T?> {
    @Volatile
    private var instance: T? = null

    private val deathRecipient = IBinder.DeathRecipient {
        instance = null
    }

    fun invalidate() {
        synchronized(this) {
            instance = null
        }
    }

    override fun getValue(thisRef: Any?, property: KProperty<*>): T? {
        instance?.let { return it }
        return synchronized(this) {
            instance?.let { return it }
            val binder = ServiceManager.getService(name) ?: return null
            try {
                binder.linkToDeath(deathRecipient, 0)
                val svc = asInterface(binder)
                instance = svc
                svc
            } catch (_: RemoteException) {
                null
            }
        }
    }
}

object SystemServices {
    private const val TAG = "KsuPromptSysSvc"

    private val activityManagerProp =
        SystemService(Context.ACTIVITY_SERVICE, IActivityManager.Stub::asInterface)
    private val notificationManagerProp =
        SystemService(Context.NOTIFICATION_SERVICE, INotificationManager.Stub::asInterface)
    private val packageManagerProp =
        SystemService("package", IPackageManager.Stub::asInterface)
    private val userManagerProp =
        SystemService(Context.USER_SERVICE, IUserManager.Stub::asInterface)

    val activityManager: IActivityManager? by activityManagerProp
    val notificationManager: INotificationManager? by notificationManagerProp
    val packageManager: IPackageManager? by packageManagerProp
    val userManager: IUserManager? by userManagerProp

    /**
     * Clear cached proxies and Android framework singletons after `system_server` dies/restarts
     * (mirrors VectorDaemon.clearSystemCaches so PendingIntent/AMS calls recover cleanly).
     */
    fun invalidateAllAndClearFrameworkCaches() {
        activityManagerProp.invalidate()
        notificationManagerProp.invalidate()
        packageManagerProp.invalidate()
        userManagerProp.invalidate()
        FakeContext.clearCaches()

        runCatching {
            val smCls = ServiceManager::class.java
            runCatching {
                smCls.getDeclaredField("sServiceManager").apply {
                    isAccessible = true
                    set(null, null)
                }
            }
            runCatching {
                val cache = smCls.getDeclaredField("sCache").apply { isAccessible = true }.get(null)
                if (cache is MutableMap<*, *>) {
                    cache.clear()
                }
            }
            runCatching {
                val singleton = ActivityManager::class.java
                    .getDeclaredField("IActivityManagerSingleton")
                    .apply { isAccessible = true }
                    .get(null)
                if (singleton != null) {
                    val mInstance = Class.forName("android.util.Singleton")
                        .getDeclaredField("mInstance")
                        .apply { isAccessible = true }
                    synchronized(singleton) {
                        mInstance.set(singleton, null)
                    }
                }
            }
        }.onFailure {
            Log.w(TAG, "clearFrameworkCaches warning: ${it.message}")
        }
    }
}

object SystemContext {
    // ContextImpl is package-private on Android. Resolve virtual calls through public Context.
    val context: Context
        get() = ActivityThread.currentActivityThread().systemContext

    @Volatile
    var appThread: IApplicationThread? = null

    @Volatile
    var activityToken: IBinder? = null

    val isReady: Boolean
        get() = appThread?.asBinder()?.isBinderAlive == true
}
