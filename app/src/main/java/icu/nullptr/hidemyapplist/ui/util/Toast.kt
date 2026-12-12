package icu.nullptr.hidemyapplist.ui.util

import androidx.annotation.StringRes
import androidx.fragment.app.Fragment
import com.google.android.material.snackbar.Snackbar
import org.frknkrc44.hma_oss.R

fun Fragment.showToast(@StringRes resId: Int, duration: Int = Snackbar.LENGTH_SHORT) {
    showToast(getString(resId), duration)
}

fun Fragment.showToast(message: CharSequence, duration: Int = Snackbar.LENGTH_SHORT) {
    val hostView = activity?.window?.decorView ?: view ?: return
    Snackbar.make(hostView, message, duration).apply {
        if (duration == Snackbar.LENGTH_INDEFINITE) {
            setCloseIconVisible(true)
            setCloseIconResource(R.drawable.check_24px)
        }
    }.show()
}

fun Fragment.showNeedRebootToast() = showToast(
    R.string.settings_need_reboot,
    Snackbar.LENGTH_LONG,
)
