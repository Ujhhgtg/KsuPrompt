package dev.ujhhgtg.ksuprompt.host

import java.util.Locale

/**
 * Runtime localization supporting English (`en`), Simplified Chinese (`zh-Hans`),
 * and Traditional Chinese (`zh-Hant`).
 *
 * Reads Android's live `persist.sys.locale` property (falling back to `Locale.getDefault()`)
 * so changing the system language takes effect immediately without restarting `ksuprompt-host`.
 */
object Strings {
    enum class Lang {
        EN,
        ZH_HANS,
        ZH_HANT,
    }

    fun resolveLang(rawLocaleTag: String?): Lang {
        val tag = rawLocaleTag?.trim().orEmpty()
        if (tag.isEmpty()) return Lang.EN
        val normalized = tag.replace('_', '-').lowercase(Locale.ROOT)
        if (!normalized.startsWith("zh")) return Lang.EN
        val parts = normalized.split('-')
        if ("hant" in parts || "tw" in parts || "hk" in parts || "mo" in parts) {
            return Lang.ZH_HANT
        }
        return Lang.ZH_HANS
    }

    fun currentLang(): Lang {
        val sysProp = runCatching {
            val sp = Class.forName("android.os.SystemProperties")
            val get = sp.getMethod("get", String::class.java, String::class.java)
            (get.invoke(null, "persist.sys.locale", "") as? String).orEmpty()
                .ifEmpty { (get.invoke(null, "ro.product.locale", "") as? String).orEmpty() }
        }.getOrDefault("")
        val tag = sysProp.ifEmpty { Locale.getDefault().toLanguageTag() }
        return resolveLang(tag)
    }

    fun channelName(lang: Lang = currentLang()): String = when (lang) {
        Lang.EN -> "KernelSU Authorization"
        Lang.ZH_HANS -> "KernelSU 授权"
        Lang.ZH_HANT -> "KernelSU 授權"
    }

    fun setting(item: Setting, enabled: Boolean, lang: Lang): String {
        val label = when (item) {
            Setting.LIVE -> when (lang) {
                Lang.EN -> "Prefer Live Updates for su"
                Lang.ZH_HANS -> "su 授权优先使用实时通知"
                Lang.ZH_HANT -> "su 授權優先使用即時通知"
            }
            Setting.TOAST -> when (lang) {
                Lang.EN -> "Show Toast on su success"
                Lang.ZH_HANS -> "su 授权成功时弹出 Toast 提示"
                Lang.ZH_HANT -> "su 授權成功時顯示 Toast 提示"
            }
            Setting.DEDUP -> when (lang) {
                Lang.EN -> "Suppress duplicate Toasts"
                Lang.ZH_HANS -> "Toast 提示去重"
                Lang.ZH_HANT -> "避免重複的 Toast 提示"
            }
        }
        val state = when (lang) {
            Lang.EN -> if (enabled) "Enabled" else "Disabled"
            Lang.ZH_HANS -> if (enabled) "已启用" else "已禁用"
            Lang.ZH_HANT -> if (enabled) "已啟用" else "已停用"
        }
        return "$label [$state]"
    }

    fun toggleAction(enabled: Boolean, lang: Lang) = when (lang) {
        Lang.EN -> if (enabled) "Disable" else "Enable"
        Lang.ZH_HANS -> if (enabled) "禁用" else "启用"
        Lang.ZH_HANT -> if (enabled) "停用" else "啟用"
    }

    fun nextAction(lang: Lang) = when (lang) {
        Lang.EN -> "Next"
        Lang.ZH_HANS -> "下一项"
        Lang.ZH_HANT -> "下一項"
    }

    fun saveAction(lang: Lang) = when (lang) {
        Lang.EN -> "Save"
        Lang.ZH_HANS -> "保存"
        Lang.ZH_HANT -> "儲存"
    }

    fun saveFailed(lang: Lang = currentLang()) = when (lang) {
        Lang.EN -> "Could not save settings. Try again."
        Lang.ZH_HANS -> "设置保存失败，请重试"
        Lang.ZH_HANT -> "設定儲存失敗，請重試"
    }

    fun rootToast(appName: String, lang: Lang = currentLang()) = when (lang) {
        Lang.EN -> "$appName was granted superuser rights"
        Lang.ZH_HANS -> "$appName 已被授予超级用户权限"
        Lang.ZH_HANT -> "$appName 已被授予超級使用者權限"
    }

    fun actionAllowOnly(lang: Lang = currentLang()): String = when (lang) {
        Lang.EN -> "Allow"
        Lang.ZH_HANS -> "仅授权"
        Lang.ZH_HANT -> "僅授權"
    }

    fun actionAllowRestart(lang: Lang = currentLang()): String = when (lang) {
        Lang.EN -> "Allow & Restart"
        Lang.ZH_HANS -> "授权并重启"
        Lang.ZH_HANT -> "授權並重新啟動"
    }

    fun actionIgnore(lang: Lang = currentLang()): String = when (lang) {
        Lang.EN -> "Ignore"
        Lang.ZH_HANS -> "忽略"
        Lang.ZH_HANT -> "忽略"
    }

    fun promptTitle(userId: Int, userName: String?, lang: Lang = currentLang()): String {
        val suffix = if (userId == 0) {
            ""
        } else {
            val clean = userName?.trim().orEmpty()
            when (lang) {
                Lang.EN -> if (clean.isNotEmpty()) " [User $clean ($userId)]" else " [User $userId]"
                Lang.ZH_HANS -> if (clean.isNotEmpty()) " [用户 $clean($userId)]" else " [用户 $userId]"
                Lang.ZH_HANT -> if (clean.isNotEmpty()) " [使用者 $clean($userId)]" else " [使用者 $userId]"
            }
        }
        return when (lang) {
            Lang.EN -> "Root Authorization Request$suffix"
            Lang.ZH_HANS -> "Root 授权请求$suffix"
            Lang.ZH_HANT -> "Root 授權請求$suffix"
        }
    }

    fun promptBody(
        uid: Int,
        primaryLabel: String,
        primaryPackage: String,
        packageNames: List<String>,
        lang: Lang = currentLang(),
    ): String {
        if (packageNames.size <= 1) {
            val pkg = packageNames.firstOrNull() ?: primaryPackage
            val nameDesc = if (primaryLabel.isEmpty() || primaryLabel == pkg) {
                "$pkg (UID $uid)"
            } else {
                "$primaryLabel ($pkg, UID $uid)"
            }
            return when (lang) {
                Lang.EN -> "$nameDesc attempted to run su"
                Lang.ZH_HANS -> "$nameDesc 尝试执行 su"
                Lang.ZH_HANT -> "$nameDesc 嘗試執行 su"
            }
        }
        val joined = packageNames.joinToString(", ")
        return when (lang) {
            Lang.EN ->
                "Shared UID $uid (${packageNames.size} apps: $joined) attempted to run su; granting or restarting applies to the entire UID"
            Lang.ZH_HANS ->
                "共享 UID $uid（共 ${packageNames.size} 个应用：$joined）尝试执行 su；授权与重启将作用于整个 UID"
            Lang.ZH_HANT ->
                "共用 UID $uid（共 ${packageNames.size} 個應用程式：$joined）嘗試執行 su；授權與重新啟動將套用於整個 UID"
        }
    }

    fun displayTarget(displayName: String, sharedPkgCount: Int, lang: Lang = currentLang()): String {
        if (sharedPkgCount <= 1) return displayName
        return when (lang) {
            Lang.EN -> "$displayName and ${sharedPkgCount - 1} other shared-UID apps"
            Lang.ZH_HANS -> "$displayName 等 $sharedPkgCount 个共享 UID 应用"
            Lang.ZH_HANT -> "$displayName 等 $sharedPkgCount 個共用 UID 應用程式"
        }
    }

    fun statusTitleAndBody(
        kind: String,
        displayName: String,
        sharedPkgCount: Int,
        detail: String?,
        lang: Lang = currentLang(),
    ): Pair<String, String> {
        val target = displayTarget(displayName, sharedPkgCount, lang)
        return when (kind) {
            "granted" -> when (lang) {
                Lang.EN -> "Root Access Granted" to "$target now has KernelSU root access"
                Lang.ZH_HANS -> "已授予 Root 权限" to "$target 已获得 KernelSU Root 权限"
                Lang.ZH_HANT -> "已授予 Root 權限" to "$target 已取得 KernelSU Root 權限"
            }
            "granted_and_restarted" -> when (lang) {
                Lang.EN -> "Granted & Restarted" to "$target now has root access and was relaunched"
                Lang.ZH_HANS -> "已授权并重启" to "$target 已获得 Root 权限并重新打开"
                Lang.ZH_HANT -> "已授權並重新啟動" to "$target 已取得 Root 權限並重新開啟"
            }
            "granted_restart_failed" -> {
                val reason = localizedRestartReason(detail, lang)
                when (lang) {
                    Lang.EN -> "Root Access Granted" to "$target was granted root, but could not be relaunched ($reason)"
                    Lang.ZH_HANS -> "已授予 Root 权限" to "$target 权限已生效，但未能重新打开（$reason）"
                    Lang.ZH_HANT -> "已授予 Root 權限" to "$target 權限已生效，但未能重新開啟（$reason）"
                }
            }
            "identity_changed" -> when (lang) {
                Lang.EN -> "App State Changed" to "$target was uninstalled, updated, or re-signed; action ignored"
                Lang.ZH_HANS -> "应用状态已变更" to "$target 已卸载、升级或签名改变，旧按钮已失效"
                Lang.ZH_HANT -> "應用程式狀態已變更" to "$target 已解除安裝、更新或簽章變更，舊按鈕已失效"
            }
            "verify_timeout" -> when (lang) {
                Lang.EN -> "Authorization Canceled" to "Timed out verifying $target; permissions unchanged"
                Lang.ZH_HANS -> "授权已取消" to "$target 校验超时，未修改权限"
                Lang.ZH_HANT -> "授權已取消" to "$target 驗證逾時，未變更權限"
            }
            "grant_readback_failed" -> when (lang) {
                Lang.EN -> "Authorization Unconfirmed" to "KernelSU readback did not confirm root access for $target"
                Lang.ZH_HANS -> "授权结果异常" to "$target 授权读回未确认成功"
                Lang.ZH_HANT -> "授權結果異常" to "$target 授權讀回未確認成功"
            }
            "grant_write_failed" -> when (lang) {
                Lang.EN -> "Authorization Failed" to "Failed to write KernelSU policy for $target"
                Lang.ZH_HANS -> "授权失败" to "$target 写入 KernelSU 策略失败"
                Lang.ZH_HANT -> "授權失敗" to "$target 寫入 KernelSU 原則失敗"
            }
            "grant_spawn_failed" -> {
                val err = detail.orEmpty()
                when (lang) {
                    Lang.EN -> "Authorization Failed" to "Failed to start authorization helper: $err"
                    Lang.ZH_HANS -> "授权失败" to "无法启动授权程序：$err"
                    Lang.ZH_HANT -> "授權失敗" to "無法啟動授權程式：$err"
                }
            }
            else -> when (lang) {
                Lang.EN -> "KsuPrompt" to target
                Lang.ZH_HANS -> "KsuPrompt" to target
                Lang.ZH_HANT -> "KsuPrompt" to target
            }
        }
    }

    private fun localizedRestartReason(raw: String?, lang: Lang): String {
        val text = raw?.trim().orEmpty()
        return if (text.isEmpty() || text == "no_launcher" || text.contains("no launcher", ignoreCase = true)) {
            when (lang) {
                Lang.EN -> "no launcher activity"
                Lang.ZH_HANS -> "无可用的启动入口"
                Lang.ZH_HANT -> "無可用的啟動入口"
            }
        } else {
            text
        }
    }
}
