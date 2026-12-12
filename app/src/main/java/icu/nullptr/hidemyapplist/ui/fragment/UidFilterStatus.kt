package icu.nullptr.hidemyapplist.ui.fragment

internal object UidFilterStatus {
    fun summary(status: String): String = when {
        status.startsWith("READY ") -> {
            val count = status.removePrefix("READY ").trim().toIntOrNull()
            if (count != null && count >= 0) "✅ 已为 ${count} 个应用配置 UID 过滤" else "⚠️ 状态读取失败"
        }
        status == "OFF" -> "⚪ UID 过滤已关闭"
        status == "WAITING_BOOT" -> "⏳ 等待系统启动完成"
        status == "PENDING" -> "⏳ 正在准备 UID 过滤"
        status.startsWith("RETRYING") -> "🔄 正在重新尝试"
        status.startsWith("ERROR") -> "⚠️ UID 过滤启动失败"
        else -> "⚠️ 后端暂不可用"
    }
}
