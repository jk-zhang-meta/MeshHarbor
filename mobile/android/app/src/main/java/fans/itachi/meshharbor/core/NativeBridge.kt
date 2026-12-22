package fans.itachi.meshharbor.core

interface NativeCallbacks {
    fun protectFd(fd: Int): Boolean
    fun onEvent(eventJson: String)
    fun onVideoFrame(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean)
    fun onRemoteInput(inputJson: String)
    fun onSshData(sessionId: String, data: ByteArray)
}

object NativeBridge {
    init { System.loadLibrary("meshharbor_mobile") }
    external fun create(storageDir: String, osName: String, memoryProfile: String, callbacks: NativeCallbacks): Long
    external fun destroy(handle: Long)
    external fun invokeJson(handle: Long, method: String, paramsJson: String): String
    external fun vpnStartFd(handle: Long, tunFd: Int, mtu: Int, vpnConfigJson: String): Int
    external fun vpnStop(handle: Long): Int
    external fun vpnRebindNetwork(handle: Long, lowPower: Boolean): Int
    external fun sshWrite(handle: Long, sessionId: String, data: ByteArray): Int
    external fun sshResize(handle: Long, sessionId: String, cols: Int, rows: Int): Int
    external fun sshClose(handle: Long, sessionId: String): Int
    external fun rcHostPushH264(handle: Long, annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean): Int
    external fun rcViewerAnnotate(handle: Long, annotateJson: String): Int
    external fun rcViewerRequestKeyframe(handle: Long): Int
}
