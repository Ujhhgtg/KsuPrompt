package dev.ujhhgtg.ksuprompt.host

import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import java.security.MessageDigest
import java.text.Collator
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject

/**
 * Resolves package identity metadata for any full UID (including multi-user, work profile,
 * and shared UIDs) via `IPackageManager` and mirrors KernelSU Manager's `pickPrimary()` rule.
 */
object PackageInspector {
    private const val TAG = "KsuPromptPkg"
    private const val PER_USER_RANGE = 100_000

    private val PREFERRED_PKG_BY_SUID = mapOf(
        "android.uid.system" to "android",
        "android.uid.phone" to "com.android.phone",
        "android.uid.bluetooth" to "com.android.bluetooth",
        "android.uid.nfc" to "com.android.nfc",
    )

    private data class ResolvedPkg(
        val packageName: String,
        val label: String,
        val sharedUserId: String?,
        val sharedUserLabel: Int,
        val firstInstallTime: Long,
        val versionCode: Long,
        val signingDigest: String,
        val launchComponent: String?,
    )

    fun queryUidJson(reqId: Long, uid: Int): JSONObject {
        val userId = uid / PER_USER_RANGE
        val userName = runCatching {
            SystemServices.userManager?.getUserInfo(userId)?.name
        }.getOrNull()

        val resolved = resolvePackages(uid, includeIdentity = true)
        val primary = pickPrimary(resolved)

        val pkgsJson = JSONArray()
        for (p in resolved) {
            pkgsJson.put(
                JSONObject().apply {
                    put("package_name", p.packageName)
                    put("label", p.label)
                    put("shared_user_id", p.sharedUserId ?: JSONObject.NULL)
                    put("shared_user_label", p.sharedUserLabel)
                    put("first_install_time", p.firstInstallTime)
                    put("version_code", p.versionCode)
                    put("signing_digest", p.signingDigest)
                    put("launch_component", p.launchComponent ?: JSONObject.NULL)
                }
            )
        }

        return JSONObject().apply {
            put("type", "uid_info")
            put("req_id", reqId)
            put("uid", uid)
            put("user_id", userId)
            put("user_name", userName ?: JSONObject.NULL)
            put("primary_package", primary?.packageName ?: JSONObject.NULL)
            put("packages", pkgsJson)
        }
    }

    fun toastLabel(uid: Int): String {
        val packages = resolvePackages(uid, includeIdentity = false)
        return pickPrimary(packages)?.label ?: "UID $uid"
    }

    private fun resolvePackages(uid: Int, includeIdentity: Boolean): List<ResolvedPkg> {
        val userId = uid / PER_USER_RANGE
        val pm = SystemServices.packageManager
        val pkgNames = runCatching {
            pm?.getPackagesForUid(uid)?.toList().orEmpty()
        }.onFailure {
            Log.w(TAG, "getPackagesForUid($uid) failed: ${it.message}")
        }.getOrDefault(emptyList())

        val resolved = mutableListOf<ResolvedPkg>()
        if (pm != null) {
            val flags = if (includeIdentity) PackageManager.GET_SIGNING_CERTIFICATES else 0
            for (pkgName in pkgNames) {
                val info = getPackageInfoCompat(pm, pkgName, flags, userId) ?: continue
                val label = resolveLabel(info)
                val digest = if (includeIdentity) computeSigningDigest(info) else ""
                val launchComp = if (includeIdentity) resolveLauncherComponent(pm, pkgName, userId) else null
                resolved.add(
                    ResolvedPkg(
                        packageName = pkgName,
                        label = label,
                        sharedUserId = info.sharedUserId,
                        sharedUserLabel = info.sharedUserLabel,
                        firstInstallTime = info.firstInstallTime,
                        versionCode = info.longVersionCode,
                        signingDigest = digest,
                        launchComponent = launchComp,
                    )
                )
            }
        }

        // Mirror KernelSU Manager SuperUserViewModel.buildGroups collator sort before pickPrimary.
        val collator = Collator.getInstance(Locale.getDefault())
        resolved.sortWith(
            Comparator<ResolvedPkg> { a, b -> collator.compare(a.label, b.label) }
                .thenBy { it.packageName }
        )

        return resolved
    }

    private fun pickPrimary(apps: List<ResolvedPkg>): ResolvedPkg? {
        if (apps.isEmpty()) return null
        val labeled = apps.filter { it.sharedUserLabel != 0 }
        if (labeled.isNotEmpty()) {
            return labeled.minWith(compareBy({ it.packageName.length }, { it.packageName }))
        }
        val bySuid = apps
            .groupBy { it.sharedUserId ?: "" }
            .filterKeys { it.startsWith("android.uid.") }
        if (bySuid.isEmpty()) return apps.first()
        val suid = bySuid.keys.minOf { it }
        val group = bySuid[suid] ?: apps
        PREFERRED_PKG_BY_SUID[suid]?.let { preferred ->
            group.firstOrNull { it.packageName == preferred }?.let { return it }
        }
        return group.minWith(compareBy({ it.packageName.length }, { it.packageName }))
    }

    private fun getPackageInfoCompat(
        pm: android.content.pm.IPackageManager,
        pkgName: String,
        flags: Int,
        userId: Int,
    ): PackageInfo? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkgName, flags.toLong(), userId)
            } else {
                pm.getPackageInfo(pkgName, flags, userId)
            }
        }.getOrNull()
    }

    private fun resolveLabel(info: PackageInfo): String {
        val appInfo = info.applicationInfo ?: return info.packageName
        val nonLocalized = appInfo.nonLocalizedLabel?.toString()
        if (!nonLocalized.isNullOrBlank()) return nonLocalized
        return runCatching {
            val label = SystemContext.context.packageManager.getApplicationLabel(appInfo)
            label.toString().ifBlank { info.packageName }
        }.onFailure {
            Log.w(TAG, "Cannot load application label for ${info.packageName}", it)
        }.getOrDefault(info.packageName)
    }

    private fun computeSigningDigest(info: PackageInfo): String {
        val sigs = runCatching {
            val si = info.signingInfo ?: return@runCatching emptyArray()
            if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        }.getOrNull().orEmpty()

        if (sigs.isEmpty()) return ""
        val md = MessageDigest.getInstance("SHA-256")
        return sigs
            .map { sig ->
                md.reset()
                md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
            }
            .sorted()
            .joinToString(",")
    }

    private fun resolveLauncherComponent(
        pm: android.content.pm.IPackageManager,
        pkgName: String,
        userId: Int,
    ): String? {
        val intent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
            setPackage(pkgName)
        }
        val list = runCatching {
            val slice = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(intent, null, 0L, userId)
            } else {
                pm.queryIntentActivities(intent, null, 0, userId)
            }
            slice?.list.orEmpty()
        }.getOrDefault(emptyList())

        val first = list.firstOrNull()?.activityInfo ?: return null
        return "${first.packageName}/${first.name}"
    }
}
