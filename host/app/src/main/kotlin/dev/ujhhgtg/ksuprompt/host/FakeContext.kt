package dev.ujhhgtg.ksuprompt.host

import android.app.ActivityThread
import android.app.Notification
import android.content.ContentResolver
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.content.res.Resources
import android.os.Build
import android.os.UserHandle
import android.util.Log

/**
 * Minimal `"android"` package context used by `ksuprompt-host` to construct Notifications
 * and real AMS-backed `PendingIntent`s (patterned after Vector/LSPosed's `FakeContext`).
 */
class FakeContext(
    private val targetUserId: Int = 0,
    private val fakePackageName: String = "android",
) : ContextWrapper(null) {

    companion object {
        private const val TAG = "KsuPromptFakeCtx"

        @Volatile
        var nullProvider = false

        @Volatile
        private var systemAppInfo: ApplicationInfo? = null

        @Volatile
        private var cachedTheme: Resources.Theme? = null

        fun clearCaches() {
            systemAppInfo = null
            cachedTheme = null
        }

        /**
         * Bypass Android 15/16 `Notification.Builder` reading `content://settings/config`
         * via `android.app.FeatureFlagsImpl.systemui_is_cached` (ported from Vector2 Workarounds.kt).
         */
        fun applyNotificationWorkaround() {
            if (Build.VERSION.SDK_INT in 35..36) {
                runCatching {
                    val cls = Class.forName("android.app.FeatureFlagsImpl")
                    val field = cls.getDeclaredField("systemui_is_cached").apply {
                        isAccessible = true
                    }
                    field.set(null, true)
                }.onFailure {
                    if (it !is ClassNotFoundException) {
                        Log.w(TAG, "systemui_is_cached workaround skipped: ${it.message}")
                    }
                }
            }
            runCatching {
                Notification.Builder(FakeContext(), "ksuprompt_probe").build()
            }.onFailure {
                if (it is AbstractMethodError) {
                    nullProvider = !nullProvider
                } else {
                    Log.w(TAG, "Dummy notification probe warning: ${it.message}")
                }
            }
        }
    }

    override fun getPackageName(): String = fakePackageName

    override fun getOpPackageName(): String = "android"

    override fun getAttributionTag(): String? = null

    fun getUserId(): Int = targetUserId

    fun getUser(): UserHandle = UserHandle.getUserHandleForUid(targetUserId * 100000)

    override fun getResources(): Resources {
        val sysRes = runCatching {
            ActivityThread.currentActivityThread()?.systemContext?.resources
        }.getOrNull()
        return sysRes ?: Resources.getSystem()
    }

    override fun getTheme(): Resources.Theme {
        cachedTheme?.let { return it }
        val theme = resources.newTheme()
        cachedTheme = theme
        return theme
    }

    override fun getApplicationInfo(): ApplicationInfo {
        systemAppInfo?.let { return it }
        val info = runCatching {
            val pm = SystemServices.packageManager ?: return@runCatching null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo("android", 0L, 0)
            } else {
                pm.getApplicationInfo("android", 0, 0)
            }
        }.getOrNull()
        if (info != null) {
            systemAppInfo = info
            return info
        }
        return ApplicationInfo().apply { packageName = "android" }
    }

    override fun getContentResolver(): ContentResolver? {
        return if (nullProvider) null else object : ContentResolver(this) {}
    }
}
