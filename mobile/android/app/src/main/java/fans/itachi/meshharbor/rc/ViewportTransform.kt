package fans.itachi.meshharbor.rc

import kotlin.math.max

/**
 * Pure geometric transform for mapping touch coordinates on a pinched/panned letterboxed
 * video viewport to exact normalized `[0.0, 1.0]` remote screen coordinates and back.
 */
data class VideoRect(
    val left: Float,
    val top: Float,
    val width: Float,
    val height: Float,
)

object ViewportTransform {

    fun computeFittedVideoRect(
        viewportWidth: Float,
        viewportHeight: Float,
        videoWidth: Int,
        videoHeight: Int,
    ): VideoRect {
        if (viewportWidth <= 0f || viewportHeight <= 0f) {
            return VideoRect(0f, 0f, 1f, 1f)
        }
        val vw = if (videoWidth > 0) videoWidth.toFloat() else 16f
        val vh = if (videoHeight > 0) videoHeight.toFloat() else 9f
        val videoAspect = vw / vh
        val viewAspect = viewportWidth / viewportHeight

        return if (viewAspect > videoAspect) {
            val h = viewportHeight
            val w = h * videoAspect
            VideoRect(left = (viewportWidth - w) * 0.5f, top = 0f, width = w, height = h)
        } else {
            val w = viewportWidth
            val h = w / videoAspect
            VideoRect(left = 0f, top = (viewportHeight - h) * 0.5f, width = w, height = h)
        }
    }

    fun clampPan(
        panX: Float,
        panY: Float,
        scale: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        videoRect: VideoRect,
    ): Pair<Float, Float> {
        val scaledW = videoRect.width * scale
        val scaledH = videoRect.height * scale
        val maxPanX = max(0f, (scaledW - viewportWidth) * 0.5f)
        val maxPanY = max(0f, (scaledH - viewportHeight) * 0.5f)
        return panX.coerceIn(-maxPanX, maxPanX) to panY.coerceIn(-maxPanY, maxPanY)
    }

    /**
     * Converts a screen-space touch coordinate `(touchX, touchY)` inside the viewport
     * through the inverse of `graphicsLayer(scale, translationX=panX, translationY=panY)`
     * and the letterbox video rect into normalized `[0f..1f]` PC screen coordinates.
     */
    fun screenToNormalizedVideo(
        touchX: Float,
        touchY: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        videoRect: VideoRect,
        scale: Float,
        panX: Float,
        panY: Float,
    ): Pair<Float, Float> {
        val safeScale = scale.coerceAtLeast(0.01f)
        val cx = viewportWidth * 0.5f
        val cy = viewportHeight * 0.5f
        val unscaledX = (touchX - panX - cx) / safeScale + cx
        val unscaledY = (touchY - panY - cy) / safeScale + cy

        val nx = ((unscaledX - videoRect.left) / videoRect.width.coerceAtLeast(1f)).coerceIn(0f, 1f)
        val ny = ((unscaledY - videoRect.top) / videoRect.height.coerceAtLeast(1f)).coerceIn(0f, 1f)
        return nx to ny
    }

    /**
     * Forward mapping from normalized `[0f..1f]` video coordinates to unscaled viewport coordinates
     * (used inside a Canvas sharing the video's `graphicsLayer` transform).
     */
    fun normalizedVideoToUnscaled(
        nx: Float,
        ny: Float,
        videoRect: VideoRect,
    ): Pair<Float, Float> {
        val x = videoRect.left + nx.coerceIn(0f, 1f) * videoRect.width
        val y = videoRect.top + ny.coerceIn(0f, 1f) * videoRect.height
        return x to y
    }
}
