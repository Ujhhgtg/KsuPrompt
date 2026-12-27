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
import android.os.Process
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
    private val onAllowLivePromotion: (uid: Int) -> Boolean = { false },
) {
    companion object {
        private const val TAG = "KsuPromptNotif"
        private const val SYSTEM_PKG = "android"
        private const val SYSTEM_UID = Process.SYSTEM_UID
        private const val LIVE_DELEGATE_PKG = "com.android.shell"
        private const val LIVE_DELEGATE_UID = Process.SHELL_UID
        private const val LIVE_SHORT_CRITICAL_TEXT = "su"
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

    @Volatile
    private var lastLiveChannelLang: Strings.Lang? = null

    private data class PostedPrompt(
        val pkg: String,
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
            lastLiveChannelLang = null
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

    private fun buildAuthChannel(lang: Strings.Lang): NotificationChannel =
        NotificationChannel(
            CHANNEL_ID,
            Strings.channelName(lang),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }

    @Synchronized
    private fun ensureChannelCreated(lang: Strings.Lang = Strings.currentLang()) {
        if (lastChannelLang == lang) return
        val nm = SystemServices.notificationManager ?: return
        runCatching {
            nm.createNotificationChannelsForPackage(
                SYSTEM_PKG,
                SYSTEM_UID,
                ParceledListSlice(listOf(buildAuthChannel(lang))),
            )
            enableColorOsAppBannerIfNeeded(SYSTEM_PKG, SYSTEM_UID)
            lastChannelLang = lang
        }.onFailure {
            Log.e(TAG, "createNotificationChannelsForPackage($SYSTEM_PKG) failed", it)
        }
    }

    @Synchronized
    private fun ensureLiveChannelCreated(lang: Strings.Lang): Boolean {
        if (lastLiveChannelLang == lang) return true
        val nm = SystemServices.notificationManager ?: return false
        return runCatching {
            nm.createNotificationChannelsForPackage(
                LIVE_DELEGATE_PKG,
                LIVE_DELEGATE_UID,
                ParceledListSlice(listOf(buildAuthChannel(lang))),
            )
            enableColorOsAppBannerIfNeeded(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID)
            lastLiveChannelLang = lang
            true
        }.onFailure {
            Log.w(TAG, "createNotificationChannelsForPackage($LIVE_DELEGATE_PKG) failed", it)
        }.getOrDefault(false)
    }

    /**
     * ColorOS / OxygenOS attaches `OplusNotificationManagerServiceEnhance` as the Binder extension
     * of `notification` and defaults package `"android"`'s `mAppShowBanner` to `false`, causing
     * `OplusNotificationRecordExtImpl.adjustImportanceForPackage` to cap `IMPORTANCE_HIGH (4)` down
     * to `IMPORTANCE_DEFAULT (3)` (suppressing heads-up banners). Enabling the app banner flag
     * restores standard AOSP importance behavior for `IMPORTANCE_HIGH` channels without affecting
     * lower-importance channels. No-op on non-ColorOS devices.
     */
    private fun enableColorOsAppBannerIfNeeded(pkg: String, uid: Int) {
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
            val enabled = (getAppBanner.invoke(oplusNm, pkg, uid) as? Boolean) ?: false
            if (!enabled) {
                val setAppBanner = oplusNm.javaClass.getMethod(
                    "setAppBanner",
                    String::class.java,
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                )
                setAppBanner.invoke(oplusNm, pkg, uid, true)
                Log.i(TAG, "Enabled ColorOS app banner for '$pkg' (uid=$uid)")
            }
        }.onFailure {
            if (it !is ClassNotFoundException && it !is NoSuchMethodException) {
                Log.w(TAG, "ColorOS banner check skipped for '$pkg': ${it.message}")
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
                SystemServices.notificationManager?.let { cancelTag(it, SYSTEM_PKG, SETTINGS_TAG, SETTINGS_ID, 0) }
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

    /**
     * Workaround for AOSP SystemUI hiding Live Updates status bar chips posted by `"android"`
     * (`uid=1000`): `NotifChipsViewModel` hides any chip whose posting UID has
     * `ActivityManager.getUidImportance(uid) <= IMPORTANCE_FOREGROUND`, which is permanently true
     * for `system_server` (`PROCESS_STATE_PERSISTENT`).
     *
     * Delegating ONLY Live Updates prompts to `com.android.shell` (`uid=2000`, non-persistent,
     * holds `POST_NOTIFICATIONS` and `SUBSTITUTE_NOTIFICATION_APP_NAME`) via
     * `NMS.resolveNotificationUid` (`isCallerAndroid`) allows the status bar chip to render while
     * standard non-live notifications continue posting directly as `"android"`.
     */
    private fun prepareLiveUpdateDelegate(lang: Strings.Lang): Boolean {
        if (Build.VERSION.SDK_INT < 36) return false
        val nm = SystemServices.notificationManager ?: return false
        return runCatching {
            if (!ensureLiveChannelCreated(lang)) return false

            if (!nm.areNotificationsEnabledForPackage(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID)) {
                nm.setNotificationsEnabledForPackage(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID, true)
                if (!nm.areNotificationsEnabledForPackage(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID)) {
                    return false
                }
            }

            val channel = nm.getNotificationChannelForPackage(
                LIVE_DELEGATE_PKG,
                LIVE_DELEGATE_UID,
                CHANNEL_ID,
                null,
                false,
            ) ?: return false
            if (channel.importance <= NotificationManager.IMPORTANCE_MIN) return false

            if (!nm.appCanBePromoted(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID)) {
                // Standard `setCanBePromoted` notifies `PermissionPolicyService`, which
                // asynchronously resets `OP_POST_PROMOTED_NOTIFICATIONS` back to default because
                // `com.android.shell` does not declare that permission in its manifest. Grant via
                // `ksuprompt-zygisk`'s `_KSL` bridge (`setUidModeFromPermissionPolicy`) instead.
                if (!onAllowLivePromotion(LIVE_DELEGATE_UID)) {
                    return false
                }
                if (!nm.appCanBePromoted(LIVE_DELEGATE_PKG, LIVE_DELEGATE_UID)) return false
            }

            true
        }.onFailure { Log.w(TAG, "Live Updates unavailable", it) }.getOrDefault(false)
    }

    private fun buildLivePrompt(builder: Notification.Builder): Notification? {
        builder.setOngoing(true)
        // The documented EXTRA_REQUEST_PROMOTED_ONGOING and EXTRA_SHORT_CRITICAL_TEXT are what
        // setRequestPromotedOngoing(true) and setShortCriticalText(...) write.
        builder.extras.putBoolean("android.requestPromotedOngoing", true)
        builder.extras.putString("android.shortCriticalText", LIVE_SHORT_CRITICAL_TEXT)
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
        fun enqueue(pkg: String, notification: Notification, user: Int): Int {
            @Suppress("DEPRECATION")
            notification.priority = Notification.PRIORITY_HIGH
            nm.enqueueNotificationWithTag(pkg, SYSTEM_PKG, tag, notifId, notification, user)
            return user
        }

        val liveUser = if (preferLive && prepareLiveUpdateDelegate(lang)) {
            runCatching {
                buildLivePrompt(promptBuilder())?.let { notif ->
                    runCatching {
                        enqueue(LIVE_DELEGATE_PKG, notif, enqueueUser)
                    }.recoverCatching {
                        if (enqueueUser == 0) throw it
                        enqueue(LIVE_DELEGATE_PKG, notif, 0)
                    }.getOrThrow()
                }
            }.onFailure { Log.w(TAG, "Live Update failed for prompt #$promptId", it) }.getOrNull()
        } else null

        val postedPkg = if (liveUser != null) LIVE_DELEGATE_PKG else SYSTEM_PKG
        val postedUser = liveUser ?: runCatching {
            enqueue(SYSTEM_PKG, promptBuilder().build(), enqueueUser)
        }.recoverCatching {
            if (enqueueUser == 0) throw it
            enqueue(SYSTEM_PKG, promptBuilder().build(), 0)
        }.onFailure {
            Log.e(TAG, "Failed to post prompt #$promptId", it)
        }.getOrNull()

        if (postedUser != null) {
            postedPrompts[promptId] = PostedPrompt(
                pkg = postedPkg,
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
        val targetPkg = posted?.pkg ?: SYSTEM_PKG
        if (targetPkg == LIVE_DELEGATE_PKG) {
            ensureLiveChannelCreated(lang)
        }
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
            nm.enqueueNotificationWithTag(targetPkg, SYSTEM_PKG, tag, notifId, notif, targetUser)
        }.recoverCatching {
            if (targetUser == 0) throw it
            nm.enqueueNotificationWithTag(targetPkg, SYSTEM_PKG, tag, notifId, notif, 0)
        }.onFailure {
            Log.e(TAG, "Failed to update prompt #$promptId", it)
        }
    }

    fun cancelPrompt(promptId: Long, userId: Int) {
        val nm = SystemServices.notificationManager ?: return
        val tag = promptTag(promptId)
        val notifId = promptNotifId(promptId)
        val posted = postedPrompts.remove(promptId)
        val targetUser = posted?.userId ?: if (userId == 0) 0 else USER_ALL
        if (posted != null) {
            cancelTag(nm, posted.pkg, tag, notifId, targetUser)
            if (targetUser != 0) {
                cancelTag(nm, posted.pkg, tag, notifId, 0)
            }
        } else {
            cancelTag(nm, SYSTEM_PKG, tag, notifId, targetUser)
            if (targetUser != 0) {
                cancelTag(nm, SYSTEM_PKG, tag, notifId, 0)
            }
            if (Build.VERSION.SDK_INT >= 36) {
                cancelTag(nm, LIVE_DELEGATE_PKG, tag, notifId, targetUser)
                if (targetUser != 0) {
                    cancelTag(nm, LIVE_DELEGATE_PKG, tag, notifId, 0)
                }
            }
        }
    }

    fun cancelAllPrompts() {
        val nm = SystemServices.notificationManager ?: return
        cancelTag(nm, SYSTEM_PKG, SETTINGS_TAG, SETTINGS_ID, 0)
        val snapshot = postedPrompts.entries.toList()
        postedPrompts.clear()
        deleteTokens.clear()
        for ((promptId, posted) in snapshot) {
            val tag = promptTag(promptId)
            val notifId = promptNotifId(promptId)
            cancelTag(nm, posted.pkg, tag, notifId, posted.userId)
            if (posted.userId != 0) {
                cancelTag(nm, posted.pkg, tag, notifId, 0)
            }
        }
    }

    private fun cancelTag(
        nm: android.app.INotificationManager,
        pkg: String,
        tag: String,
        id: Int,
        userId: Int,
    ) {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                nm.cancelNotificationWithTag(pkg, SYSTEM_PKG, tag, id, userId)
            } else {
                nm.cancelNotificationWithTag(pkg, tag, id, userId)
            }
        }.onFailure {
            Log.w(TAG, "cancelNotificationWithTag($pkg, $tag, user=$userId) failed: ${it.message}")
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
