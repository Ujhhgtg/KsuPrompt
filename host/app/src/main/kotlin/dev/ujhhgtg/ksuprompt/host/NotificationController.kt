package dev.ujhhgtg.ksuprompt.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.IIntentReceiver
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ParceledListSlice
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ServiceManager
import android.util.Log
import android.widget.Toast
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Manages KsuPrompt notifications and real AMS-backed `PendingIntent` action broadcasts
 * using `system_server`'s `IApplicationThread` and `"android"` `INotificationManager`.
 */
class NotificationController(
    private val onActionClicked: (actionToken: String) -> Unit,
    private val onPromptDismissed: (actionToken: String) -> Unit,
    private val onSaveSettings: (SettingsDraft) -> Unit,
) {
    companion object {
        private const val TAG = "KsuPromptNotif"
        private const val CHANNEL_ID = "ksuprompt_auth"
        private const val SUBST_NAME = "KsuPrompt"
        private const val SETTINGS_TAG = "ksuprompt:settings"
        private const val SETTINGS_ID = 1
        private const val BRICK_PERMISSION = "android.permission.BRICK"
        private const val USER_ALL = -1
        private const val PROMPT_TIMEOUT_MS = 60L * 60 * 1000
    }

    private val sessionAction = "dev.ujhhgtg.ksuprompt.action.${UUID.randomUUID()}"
    private var settingsDraft: SettingsDraft? = null
    private val callbackExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ksuprompt-notif-cb").apply { isDaemon = true }
    }

    @Volatile
    private var receiverRegistered = false

    @Volatile
    private var lastChannelLang: Strings.Lang? = null

    private data class PostedPrompt(
        val userId: Int,
        val liveUpdate: Boolean,
    )

    private val postedPrompts = ConcurrentHashMap<Long, PostedPrompt>()
    private val deleteTokens = ConcurrentHashMap.newKeySet<String>()

    private val smallIcon: Icon by lazy { Icon.createWithBitmap(renderMonochromeShieldHashIcon()) }

    private val receiver = object : IIntentReceiver.Stub() {
        override fun performReceive(
            intent: Intent,
            resultCode: Int,
            data: String?,
            extras: Bundle?,
            ordered: Boolean,
            sticky: Boolean,
            sendingUser: Int,
        ) {
            val uri = intent.data
            val token = uri?.lastPathSegment
            val kind = uri?.host
            if (!token.isNullOrEmpty()) {
                callbackExecutor.execute {
                    if (kind == "settings") {
                        handleSetting(token)
                    } else if (kind == "delete" || deleteTokens.remove(token)) {
                        onPromptDismissed(token)
                    } else {
                        onActionClicked(token)
                    }
                }
            }

            if (ordered) {
                runCatching {
                    val am = SystemServices.activityManager ?: return@runCatching
                    val appThread = SystemContext.appThread
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        am.finishReceiver(
                            appThread?.asBinder(),
                            resultCode,
                            data,
                            extras,
                            false,
                            intent.flags,
                        )
                    } else {
                        am.finishReceiver(this, resultCode, data, extras, false, intent.flags)
                    }
                }.onFailure {
                    Log.w(TAG, "finishReceiver failed: ${it.message}")
                }
            }
        }
    }

    @Synchronized
    fun onSystemContextChanged(ready: Boolean) {
        if (!ready) {
            receiverRegistered = false
            lastChannelLang = null
            return
        }
        ensureReceiverRegistered()
        ensureChannelCreated()
    }

    @Synchronized
    private fun ensureReceiverRegistered(): Boolean {
        if (receiverRegistered) return true
        val am = SystemServices.activityManager ?: return false
        val appThread = SystemContext.appThread ?: return false
        val filter = IntentFilter(sessionAction).apply {
            addDataScheme("ksuprompt")
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Context.RECEIVER_NOT_EXPORTED
        } else {
            0
        }

        // Register for USER_ALL so broadcasts from work profiles and secondary users arrive
        // cleanly; fall back to user 0 if a ROM rejects USER_ALL.
        val registered = registerForUser(am, appThread, filter, USER_ALL, flags) ||
            registerForUser(am, appThread, filter, 0, flags)
        receiverRegistered = registered
        if (registered) {
            Log.i(TAG, "Registered notification action receiver (action=$sessionAction)")
        } else {
            Log.e(TAG, "Failed to register notification action receiver")
        }
        return registered
    }

    private fun registerForUser(
        am: android.app.IActivityManager,
        appThread: android.app.IApplicationThread,
        filter: IntentFilter,
        userId: Int,
        flags: Int,
    ): Boolean {
        return runCatching {
            when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
                    am.registerReceiverWithFeature(
                        appThread,
                        "android",
                        null,
                        "ksuprompt",
                        receiver,
                        filter,
                        BRICK_PERMISSION,
                        userId,
                        flags,
                    )
                }
                Build.VERSION.SDK_INT == Build.VERSION_CODES.R -> {
                    am.registerReceiverWithFeature(
                        appThread,
                        "android",
                        null,
                        receiver,
                        filter,
                        BRICK_PERMISSION,
                        userId,
                        flags,
                    )
                }
                else -> {
                    am.registerReceiver(
                        appThread,
                        "android",
                        receiver,
                        filter,
                        BRICK_PERMISSION,
                        userId,
                        flags,
                    )
                }
            }
            true
        }.onFailure {
            Log.w(TAG, "registerReceiver(user=$userId) failed: ${it.message}")
        }.getOrDefault(false)
    }

    @Synchronized
    private fun ensureChannelCreated(lang: Strings.Lang = Strings.currentLang()) {
        if (lastChannelLang == lang) return
        val nm = SystemServices.notificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            Strings.channelName(lang),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        runCatching {
            nm.createNotificationChannelsForPackage(
                "android",
                1000,
                ParceledListSlice(listOf(channel)),
            )
            enableColorOsAppBannerIfNeeded()
            lastChannelLang = lang
        }.onFailure {
            Log.e(TAG, "createNotificationChannelsForPackage failed", it)
        }
    }

    /**
     * ColorOS / OxygenOS attaches `OplusNotificationManagerServiceEnhance` as the Binder extension
     * of `notification` and defaults package `"android"`'s `mAppShowBanner` to `false`, causing
     * `OplusNotificationRecordExtImpl.adjustImportanceForPackage` to cap `IMPORTANCE_HIGH (4)` down
     * to `IMPORTANCE_DEFAULT (3)` (suppressing heads-up banners). Enabling `"android"`'s app banner
     * flag restores standard AOSP importance behavior for `IMPORTANCE_HIGH` channels without
     * affecting lower-importance channels. No-op on non-ColorOS devices.
     */
    private fun enableColorOsAppBannerIfNeeded() {
        runCatching {
            val nmBinder = ServiceManager.getService(Context.NOTIFICATION_SERVICE) ?: return
            val getExtension = IBinder::class.java.getMethod("getExtension")
            val extBinder = (getExtension.invoke(nmBinder) as? IBinder) ?: return
            val stubCls = Class.forName("android.app.IOplusNotificationManager\$Stub")
            val asInterface = stubCls.getMethod("asInterface", IBinder::class.java)
            val oplusNm = asInterface.invoke(null, extBinder) ?: return
            val getAppBanner = oplusNm.javaClass.getMethod(
                "getAppBanner",
                String::class.java,
                Int::class.javaPrimitiveType,
            )
            val enabled = (getAppBanner.invoke(oplusNm, "android", 1000) as? Boolean) ?: false
            if (!enabled) {
                val setAppBanner = oplusNm.javaClass.getMethod(
                    "setAppBanner",
                    String::class.java,
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                )
                setAppBanner.invoke(oplusNm, "android", 1000, true)
                Log.i(TAG, "Enabled ColorOS app banner for 'android' (uid=1000)")
            }
        }.onFailure {
            if (it !is ClassNotFoundException && it !is NoSuchMethodException) {
                Log.w(TAG, "ColorOS banner check skipped: ${it.message}")
            }
        }
    }

    private fun buildActionPendingIntent(
        hostKind: String,
        actionToken: String,
        requestCode: Int,
    ): PendingIntent {
        val ctx = FakeContext(0)
        val intent = Intent(sessionAction).apply {
            setPackage("android")
            data = Uri.parse("ksuprompt://$hostKind/$actionToken")
        }
        return PendingIntent.getBroadcast(
            ctx,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun buildAction(
        label: String,
        actionToken: String,
        requestCode: Int,
        kind: String = "act",
    ): Notification.Action {
        val pi = buildActionPendingIntent(kind, actionToken, requestCode)
        val builder = Notification.Action.Builder(null, label, pi)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setAuthenticationRequired(true)
        }
        return builder.build()
    }

    fun showToast(message: String) {
        Handler(Looper.getMainLooper()).post {
            runCatching {
                Toast.makeText(SystemContext.context, message, Toast.LENGTH_SHORT).show()
            }.onFailure { Log.w(TAG, "Could not show Toast", it) }
        }
    }

    fun openSettings(draft: SettingsDraft) {
        callbackExecutor.execute {
            settingsDraft = draft
            postSettings(draft)
        }
    }

    private fun handleSetting(action: String) {
        val draft = settingsDraft ?: return
        when (action) {
            "toggle" -> draft.toggle()
            "next" -> draft.next()
            "save" -> return onSaveSettings(draft)
            "dismiss" -> {
                settingsDraft = null
                return
            }
            else -> return
        }
        postSettings(draft)
    }

    fun settingsSaved(success: Boolean) {
        callbackExecutor.execute {
            if (success) {
                settingsDraft = null
                SystemServices.notificationManager?.let { cancelTag(it, SETTINGS_TAG, SETTINGS_ID, 0) }
            } else {
                showToast(Strings.saveFailed())
            }
        }
    }

    private fun postSettings(draft: SettingsDraft) {
        if (!ensureReceiverRegistered()) return
        val lang = Strings.currentLang()
        ensureChannelCreated(lang)
        val nm = SystemServices.notificationManager ?: return
        val body = draft.body(lang)
        runCatching {
            val notification = Notification.Builder(FakeContext(0), CHANNEL_ID)
                .setSmallIcon(smallIcon)
                .setContentTitle(draft.title(lang))
                .setContentText(body)
                .setStyle(Notification.BigTextStyle().bigText(body))
                .setOnlyAlertOnce(true)
                .addAction(buildAction(draft.toggleLabel(lang), "toggle", 1, "settings"))
                .addAction(buildAction(Strings.nextAction(lang), "next", 2, "settings"))
                .addAction(buildAction(Strings.saveAction(lang), "save", 3, "settings"))
                .setDeleteIntent(buildActionPendingIntent("settings", "dismiss", 4))
                .build()
            notification.extras.putString("android.substName", SUBST_NAME)
            nm.enqueueNotificationWithTag("android", "android", SETTINGS_TAG, SETTINGS_ID, notification, 0)
        }.onFailure { Log.e(TAG, "Could not post settings", it) }
    }

    private fun canPostLiveUpdates(): Boolean {
        if (Build.VERSION.SDK_INT < 36) return false
        return runCatching {
            val manager = SystemContext.context.getSystemService(NotificationManager::class.java) ?: return false
            if (!manager.canPostPromotedNotifications()) return false
            val channel = manager.getNotificationChannel(CHANNEL_ID) ?: return false
            channel.importance > NotificationManager.IMPORTANCE_MIN
        }.onFailure { Log.w(TAG, "Live Updates unavailable", it) }.getOrDefault(false)
    }

    private fun buildLivePrompt(builder: Notification.Builder): Notification? {
        builder.setOngoing(true)
        // The documented EXTRA_REQUEST_PROMOTED_ONGOING is exactly what SDK 36.1's
        // setRequestPromotedOngoing(true) writes. The key also works on API 36 backports.
        builder.extras.putBoolean("android.requestPromotedOngoing", true)
        val live = builder.build()
        if (live.hasPromotableCharacteristics()) return live

        // Original API 36 requires colorization for BigTextStyle. Newer builds reject
        // colorization, so always try the modern rules first and let the OS validate.
        if (Build.VERSION.SDK_INT == 36) {
            val legacy = builder.setColorized(true).build()
            if (legacy.hasPromotableCharacteristics()) return legacy
        }
        return null
    }

    fun postPrompt(
        preferLive: Boolean,
        promptId: Long,
        uid: Int,
        userId: Int,
        userName: String?,
        primaryLabel: String,
        primaryPackage: String,
        packageNames: List<String>,
        allowOnlyAction: String,
        allowRestartAction: String,
        ignoreAction: String,
        deleteAction: String,
    ) {
        if (!ensureReceiverRegistered()) {
            Log.w(TAG, "Cannot post prompt #$promptId: system_server context not ready yet")
            return
        }
        val lang = Strings.currentLang()
        ensureChannelCreated(lang)
        val nm = SystemServices.notificationManager ?: return

        deleteTokens.add(deleteAction)

        val title = Strings.promptTitle(userId, userName, lang)
        val body = Strings.promptBody(uid, primaryLabel, primaryPackage, packageNames, lang)
        val baseCode = ((promptId and 0x0FFF_FFFFL) shl 2).toInt()
        val ctx = FakeContext(0)
        fun promptBuilder() = Notification.Builder(ctx, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setSmallIcon(smallIcon)
            .setCategory(Notification.CATEGORY_SYSTEM)
            .setOnlyAlertOnce(true)
            .setAutoCancel(false)
            .setTimeoutAfter(PROMPT_TIMEOUT_MS)
            .addAction(buildAction(Strings.actionAllowOnly(lang), allowOnlyAction, baseCode + 1))
            .addAction(buildAction(Strings.actionAllowRestart(lang), allowRestartAction, baseCode + 2))
            .addAction(buildAction(Strings.actionIgnore(lang), ignoreAction, baseCode + 3))
            .setDeleteIntent(buildActionPendingIntent("delete", deleteAction, baseCode + 4))
            .apply { extras.putString("android.substName", SUBST_NAME) }

        val tag = promptTag(promptId)
        val notifId = promptNotifId(promptId)
        val enqueueUser = if (userId == 0) 0 else USER_ALL
        fun enqueue(notification: Notification, user: Int): Int {
            @Suppress("DEPRECATION")
            notification.priority = Notification.PRIORITY_HIGH
            nm.enqueueNotificationWithTag("android", "android", tag, notifId, notification, user)
            return user
        }

        val liveUser = if (preferLive && canPostLiveUpdates()) {
            runCatching {
                buildLivePrompt(promptBuilder())?.let { enqueue(it, enqueueUser) }
            }.onFailure { Log.w(TAG, "Live Update failed for prompt #$promptId", it) }.getOrNull()
        } else null

        val postedUser = liveUser ?: runCatching {
            enqueue(promptBuilder().build(), enqueueUser)
        }.recoverCatching {
            if (enqueueUser == 0) throw it
            enqueue(promptBuilder().build(), 0)
        }.onFailure {
            Log.e(TAG, "Failed to post prompt #$promptId", it)
        }.getOrNull()

        if (postedUser != null) {
            postedPrompts[promptId] = PostedPrompt(
                userId = postedUser,
                liveUpdate = liveUser != null,
            )
        }
    }

    fun updatePromptStatus(
        promptId: Long,
        userId: Int,
        displayName: String,
        sharedPkgCount: Int,
        statusKind: String,
        statusDetail: String?,
        autoCancelMs: Long,
    ) {
        val lang = Strings.currentLang()
        ensureChannelCreated(lang)
        val nm = SystemServices.notificationManager ?: return
        val (title, body) = Strings.statusTitleAndBody(
            kind = statusKind,
            displayName = displayName,
            sharedPkgCount = sharedPkgCount,
            detail = statusDetail,
            lang = lang,
        )
        val ctx = FakeContext(0)
        val posted = postedPrompts[promptId]
        val liveUpdate = posted?.liveUpdate == true
        val builder = Notification.Builder(ctx, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setSmallIcon(smallIcon)
            .setOnlyAlertOnce(true)
            .setOngoing(liveUpdate)
            .setAutoCancel(!liveUpdate)
        if (autoCancelMs > 0) {
            builder.setTimeoutAfter(autoCancelMs)
        }
        val standard = builder.build().apply {
            extras.putString("android.substName", SUBST_NAME)
        }
        val notif = if (liveUpdate) {
            buildLivePrompt(builder)?.apply {
                extras.putString("android.substName", SUBST_NAME)
            } ?: standard
        } else {
            standard
        }
        val tag = promptTag(promptId)
        val notifId = promptNotifId(promptId)
        val targetUser = posted?.userId ?: if (userId == 0) 0 else USER_ALL
        runCatching {
            nm.enqueueNotificationWithTag("android", "android", tag, notifId, notif, targetUser)
        }.recoverCatching {
            nm.enqueueNotificationWithTag("android", "android", tag, notifId, notif, 0)
        }.onFailure {
            Log.e(TAG, "Failed to update prompt #$promptId", it)
        }
    }

    fun cancelPrompt(promptId: Long, userId: Int) {
        val nm = SystemServices.notificationManager ?: return
        val tag = promptTag(promptId)
        val notifId = promptNotifId(promptId)
        val targetUser = postedPrompts.remove(promptId)?.userId ?: if (userId == 0) 0 else USER_ALL
        cancelTag(nm, tag, notifId, targetUser)
        if (targetUser != 0) {
            cancelTag(nm, tag, notifId, 0)
        }
    }

    fun cancelAllPrompts() {
        val nm = SystemServices.notificationManager ?: return
        cancelTag(nm, SETTINGS_TAG, SETTINGS_ID, 0)
        val snapshot = postedPrompts.entries.toList()
        postedPrompts.clear()
        deleteTokens.clear()
        for ((promptId, posted) in snapshot) {
            val tag = promptTag(promptId)
            val notifId = promptNotifId(promptId)
            cancelTag(nm, tag, notifId, posted.userId)
            if (posted.userId != 0) {
                cancelTag(nm, tag, notifId, 0)
            }
        }
    }

    private fun cancelTag(
        nm: android.app.INotificationManager,
        tag: String,
        id: Int,
        userId: Int,
    ) {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                nm.cancelNotificationWithTag("android", "android", tag, id, userId)
            } else {
                nm.cancelNotificationWithTag("android", tag, id, userId)
            }
        }.onFailure {
            Log.w(TAG, "cancelNotificationWithTag($tag, user=$userId) failed: ${it.message}")
        }
    }

    private fun promptTag(promptId: Long): String = "ksuprompt:$promptId"

    private fun promptNotifId(promptId: Long): Int = (promptId and 0x7FFF_FFFFL).toInt()

    /**
     * Draw a crisp, optically centered monochrome shield + upright `#` icon directly into a
     * 96x96 (24dp @ 4x) ARGB_8888 Bitmap so `host.dex` requires zero Android APK resources.
     */
    private fun renderMonochromeShieldHashIcon(): Bitmap {
        val size = 96
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)

        val shieldPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            style = Paint.Style.STROKE
            strokeWidth = 7.5f
            strokeJoin = Paint.Join.ROUND
            strokeCap = Paint.Cap.ROUND
        }
        val shield = Path().apply {
            moveTo(48f, 8f)
            lineTo(82f, 20f)
            lineTo(82f, 46f)
            cubicTo(82f, 67f, 66f, 80f, 48f, 88f)
            cubicTo(30f, 80f, 14f, 67f, 14f, 46f)
            lineTo(14f, 20f)
            close()
        }
        canvas.drawPath(shield, shieldPaint)

        // Strictly symmetric upright `#` centered at optical center (48, 46).
        val hashPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            style = Paint.Style.STROKE
            strokeWidth = 6.5f
            strokeCap = Paint.Cap.ROUND
        }
        canvas.drawLine(40f, 31f, 40f, 61f, hashPaint)
        canvas.drawLine(56f, 31f, 56f, 61f, hashPaint)
        canvas.drawLine(32f, 39.5f, 64f, 39.5f, hashPaint)
        canvas.drawLine(32f, 52.5f, 64f, 52.5f, hashPaint)
        return bmp
    }
}
