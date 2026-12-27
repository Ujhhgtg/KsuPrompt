package dev.ujhhgtg.ksuprompt.host

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class StringsTest {
    @Test
    fun settingsCycleAndGrantToastMatchSimplifiedChineseUi() {
        val lang = Strings.Lang.ZH_HANS
        val saved = mapOf(Setting.LIVE to true, Setting.TOAST to true, Setting.DEDUP to false)
        val draft = SettingsDraft(saved)
        assertEquals("> su 授权优先使用实时通知 [已启用]", draft.title(lang))
        assertEquals("- su 授权成功时弹出 Toast 提示 [已启用]\n- Toast 提示去重 [已禁用]", draft.body(lang))
        assertEquals("禁用", draft.toggleLabel(lang))
        draft.toggle()
        assertEquals("启用", draft.toggleLabel(lang))
        assertEquals(true, saved[Setting.LIVE])
        draft.next()
        assertEquals("> su 授权成功时弹出 Toast 提示 [已启用]", draft.title(lang))
        assertEquals("- Toast 提示去重 [已禁用]\n- su 授权优先使用实时通知 [已禁用]", draft.body(lang))
        draft.next()
        draft.toggle()
        assertEquals("> Toast 提示去重 [已启用]", draft.title(lang))
        assertEquals("- su 授权优先使用实时通知 [已禁用]\n- su 授权成功时弹出 Toast 提示 [已启用]", draft.body(lang))
        draft.next()
        assertEquals("> su 授权优先使用实时通知 [已禁用]", draft.title(lang))
        assertEquals("- su 授权成功时弹出 Toast 提示 [已启用]\n- Toast 提示去重 [已启用]", draft.body(lang))
        assertEquals("示例 已被授予超级用户权限", Strings.rootToast("示例", lang))
    }

    @Test
    fun resolvesEnglishSimplifiedAndTraditionalChinese() {
        assertEquals(Strings.Lang.EN, Strings.resolveLang("en-US"))
        assertEquals(Strings.Lang.EN, Strings.resolveLang("ja-JP"))
        assertEquals(Strings.Lang.EN, Strings.resolveLang(""))
        assertEquals(Strings.Lang.EN, Strings.resolveLang(null))

        assertEquals(Strings.Lang.ZH_HANS, Strings.resolveLang("zh-CN"))
        assertEquals(Strings.Lang.ZH_HANS, Strings.resolveLang("zh_CN"))
        assertEquals(Strings.Lang.ZH_HANS, Strings.resolveLang("zh-Hans-CN"))
        assertEquals(Strings.Lang.ZH_HANS, Strings.resolveLang("zh-SG"))

        assertEquals(Strings.Lang.ZH_HANT, Strings.resolveLang("zh-TW"))
        assertEquals(Strings.Lang.ZH_HANT, Strings.resolveLang("zh_HK"))
        assertEquals(Strings.Lang.ZH_HANT, Strings.resolveLang("zh-MO"))
        assertEquals(Strings.Lang.ZH_HANT, Strings.resolveLang("zh-Hant-TW"))
    }

    @Test
    fun formatsPromptsAndStatusesAcrossAllLocales() {
        for (lang in Strings.Lang.entries) {
            assertTrue(Strings.channelName(lang).isNotBlank())
            assertTrue(Strings.actionAllowOnly(lang).isNotBlank())
            assertTrue(Strings.actionAllowRestart(lang).isNotBlank())
            assertTrue(Strings.actionIgnore(lang).isNotBlank())

            val title = Strings.promptTitle(10, "Work", lang)
            assertTrue(title.contains("10"))
            assertTrue(title.contains("Work"))

            val singleBody = Strings.promptBody(
                uid = 10123,
                primaryLabel = "Example",
                primaryPackage = "com.example.app",
                packageNames = listOf("com.example.app"),
                lang = lang,
            )
            assertTrue(singleBody.contains("Example"))
            assertTrue(singleBody.contains("com.example.app"))
            assertTrue(singleBody.contains("10123"))

            val sharedBody = Strings.promptBody(
                uid = 10123,
                primaryLabel = "A",
                primaryPackage = "com.example.a",
                packageNames = listOf("com.example.a", "com.example.b"),
                lang = lang,
            )
            assertTrue(sharedBody.contains("com.example.a"))
            assertTrue(sharedBody.contains("com.example.b"))

            for (kind in listOf(
                "granted",
                "granted_and_restarted",
                "granted_restart_failed",
                "identity_changed",
                "verify_timeout",
                "grant_readback_failed",
                "grant_write_failed",
                "grant_spawn_failed",
            )) {
                val (stTitle, stBody) = Strings.statusTitleAndBody(kind, "Example", 1, "no_launcher", lang)
                assertTrue(stTitle.isNotBlank())
                assertTrue(stBody.isNotBlank())
            }
        }
    }
}
