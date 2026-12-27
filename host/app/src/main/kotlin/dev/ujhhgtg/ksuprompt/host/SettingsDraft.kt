package dev.ujhhgtg.ksuprompt.host

enum class Setting(val key: String) {
    LIVE("prefer_live"),
    TOAST("root_toast"),
    DEDUP("dedup_toast"),
}

class SettingsDraft(initial: Map<Setting, Boolean>) {
    private val values = initial.toMutableMap()
    private var selected = Setting.LIVE

    operator fun get(item: Setting): Boolean = values.getValue(item)

    fun toggle() {
        values[selected] = !get(selected)
    }

    private fun itemAtOffset(offset: Int) =
        Setting.entries[(selected.ordinal + offset) % Setting.entries.size]

    fun next() {
        selected = itemAtOffset(1)
    }

    fun title(lang: Strings.Lang) = "> " + Strings.setting(selected, get(selected), lang)

    fun body(lang: Strings.Lang) = (1 until Setting.entries.size).joinToString("\n") { offset ->
        val item = itemAtOffset(offset)
        "- " + Strings.setting(item, get(item), lang)
    }

    fun toggleLabel(lang: Strings.Lang) = Strings.toggleAction(get(selected), lang)
}
