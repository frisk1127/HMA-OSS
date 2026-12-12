package icu.nullptr.hidemyapplist.ui.fragment

import androidx.lifecycle.lifecycleScope
import icu.nullptr.hidemyapplist.service.ConfigManager
import icu.nullptr.hidemyapplist.service.ServiceClient
import icu.nullptr.hidemyapplist.ui.adapter.AppManageAdapter
import icu.nullptr.hidemyapplist.ui.util.navigate
import icu.nullptr.hidemyapplist.util.PackageHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.frknkrc44.hma_oss.R
import org.frknkrc44.hma_oss.ui.fragment.AppSettingsV2FragmentArgs

class AppManageFragment : AppSelectFragment() {
    override fun getFragmentTitle() = getString(R.string.title_app_manage)

    @Volatile
    private var globalUidFilterEnabled: Boolean = ConfigManager.uidFilterEnabled

    @Volatile
    private var eligibleUidPackages: Set<String> = emptySet()

    private fun groupRank(packageName: String): Int {
        if (!ConfigManager.isHideEnabled(packageName)) return 2
        if (!globalUidFilterEnabled) return 0
        return if (packageName in eligibleUidPackages) 1 else 0
    }

    override val firstComparator: Comparator<String> = Comparator { a, b ->
        groupRank(a).compareTo(groupRank(b))
    }

    override val adapter = AppManageAdapter {
        if (PackageHelper.exists(it)) {
            val args = AppSettingsV2FragmentArgs(it)
            navigate(R.id.nav_app_settings, args.toBundle())
        }
    }

    private var refreshJob: Job? = null

    private fun refreshUidState(triggerSort: Boolean) {
        refreshJob?.cancel()
        refreshJob = viewLifecycleOwner.lifecycleScope.launch {
            val (globalEnabled, eligible) = withContext(Dispatchers.IO) {
                ServiceClient.diagnoseUidFilterForPackage("")
                val enabled = ConfigManager.uidFilterEnabled
                val pkgs = if (enabled) {
                    ServiceClient.getUidFilterEligiblePackages().toHashSet()
                } else {
                    emptySet()
                }
                enabled to pkgs
            }
            globalUidFilterEnabled = globalEnabled
            eligibleUidPackages = eligible
            adapter.updateUidFilterState(globalEnabled, eligible)
            if (triggerSort) {
                sortList()
            }
        }
    }

    override fun invalidateCache() {
        refreshUidState(triggerSort = false)
        super.invalidateCache()
    }

    override fun onResume() {
        super.onResume()
        refreshUidState(triggerSort = true)
    }

    override fun onPause() {
        refreshJob?.cancel()
        refreshJob = null
        super.onPause()
    }
}
