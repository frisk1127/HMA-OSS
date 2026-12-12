package icu.nullptr.hidemyapplist.ui.fragment

import android.content.Context
import org.frknkrc44.hma_oss.R

internal object UidFilterStatus {
    fun summary(context: Context, status: String): String = when {
        status.startsWith("READY ") -> {
            val count = status.removePrefix("READY ").trim().toIntOrNull()
            if (count != null && count >= 0) {
                context.getString(R.string.uid_filter_status_ready, count)
            } else {
                context.getString(R.string.uid_filter_status_unavailable)
            }
        }
        status == "OFF" -> context.getString(R.string.uid_filter_status_off)
        status == "WAITING_BOOT" -> context.getString(R.string.uid_filter_status_waiting_boot)
        status == "PENDING" -> context.getString(R.string.uid_filter_status_pending)
        status.startsWith("RETRYING") -> context.getString(R.string.uid_filter_status_retrying)
        status.startsWith("ERROR") -> context.getString(R.string.uid_filter_status_error)
        else -> context.getString(R.string.uid_filter_status_unavailable)
    }
}
