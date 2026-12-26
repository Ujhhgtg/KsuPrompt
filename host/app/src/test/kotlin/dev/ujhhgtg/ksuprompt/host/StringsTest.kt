package dev.ujhhgtg.ksuprompt.host

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class StringsTest {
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
