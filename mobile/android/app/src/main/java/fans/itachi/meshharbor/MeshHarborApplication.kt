package fans.itachi.meshharbor

import android.app.Application
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.service.Notifications

class MeshHarborApplication : Application() {

    lateinit var core: MeshHarborCore
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        Notifications.ensureChannels(this)
        core = MeshHarborCore(this)
        core.initialize()
    }

    override fun onTerminate() {
        if (::core.isInitialized) {
            core.shutdown()
        }
        super.onTerminate()
    }

    companion object {
        @Volatile
        lateinit var instance: MeshHarborApplication
            private set
    }
}
