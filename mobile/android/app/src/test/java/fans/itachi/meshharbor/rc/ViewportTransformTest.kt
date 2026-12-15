package fans.itachi.meshharbor.rc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ViewportTransformTest {

    @Test
    fun letterboxedPortraitPhoneMapsExactCornersAndCenter() {
        // S23 Ultra portrait viewport: 1440 x 3088 viewing 1920 x 1080 PC
        val vw = 1440f
        val vh = 3088f
        val rect = ViewportTransform.computeFittedVideoRect(vw, vh, 1920, 1080)

        assertEquals(0f, rect.left, 0.01f)
        assertEquals(1440f, rect.width, 0.01f)
        assertEquals(810f, rect.height, 0.01f)
        assertEquals((3088f - 810f) / 2f, rect.top, 0.01f)

        val (cx, cy) = ViewportTransform.screenToNormalizedVideo(
            touchX = vw / 2f,
            touchY = vh / 2f,
            viewportWidth = vw,
            viewportHeight = vh,
            videoRect = rect,
            scale = 1f,
            panX = 0f,
            panY = 0f,
        )
        assertEquals(0.5f, cx, 0.001f)
        assertEquals(0.5f, cy, 0.001f)
    }

    @Test
    fun roundTripZoomAndPanInverseMappingIsSubPixelAccurate() {
        val vw = 1080f
        val vh = 2340f
        val rect = ViewportTransform.computeFittedVideoRect(vw, vh, 2560, 1440)
        val scale = 2.75f
        val (panX, panY) = ViewportTransform.clampPan(180f, -90f, scale, vw, vh, rect)

        val targets = listOf(0.15f to 0.22f, 0.5f to 0.5f, 0.88f to 0.77f)
        for ((nx, ny) in targets) {
            val (ux, uy) = ViewportTransform.normalizedVideoToUnscaled(nx, ny, rect)
            val screenX = (ux - vw / 2f) * scale + vw / 2f + panX
            val screenY = (uy - vh / 2f) * scale + vh / 2f + panY

            val (mappedX, mappedY) = ViewportTransform.screenToNormalizedVideo(
                touchX = screenX,
                touchY = screenY,
                viewportWidth = vw,
                viewportHeight = vh,
                videoRect = rect,
                scale = scale,
                panX = panX,
                panY = panY,
            )
            assertEquals(nx, mappedX, 0.001f)
            assertEquals(ny, mappedY, 0.001f)
        }
    }

    @Test
    fun clampPanPreventsOverScrollAtUnitScale() {
        val rect = ViewportTransform.computeFittedVideoRect(1440f, 3088f, 1920, 1080)
        val (px, py) = ViewportTransform.clampPan(500f, -500f, 1f, 1440f, 3088f, rect)
        assertEquals(0f, px, 0.001f)
        assertEquals(0f, py, 0.001f)

        val (pxZoom, _) = ViewportTransform.clampPan(5000f, 0f, 3f, 1440f, 3088f, rect)
        assertTrue(pxZoom > 0f)
        assertEquals((rect.width * 3f - 1440f) * 0.5f, pxZoom, 0.01f)
    }

    @Test
    fun portraitS23Viewing1280x800Preserves16By10AspectAndAlignsAnnotations() {
        val vw = 1440f
        val vh = 3088f
        val rect = ViewportTransform.computeFittedVideoRect(vw, vh, 1280, 800)

        assertEquals(1440f, rect.width, 0.01f)
        assertEquals(900f, rect.height, 0.01f)
        assertEquals(0f, rect.left, 0.01f)
        assertEquals((3088f - 900f) / 2f, rect.top, 0.01f)

        // Aspect ratio must remain 1280/800 = 1.6 (never stretched vertically to 1440/3088)
        assertEquals(1280f / 800f, rect.width / rect.height, 0.001f)

        // Corner annotation touches on fitted rect map to exact 0..1 normalized desktop coords
        val (tlX, tlY) = ViewportTransform.screenToNormalizedVideo(
            touchX = rect.left,
            touchY = rect.top,
            viewportWidth = vw,
            viewportHeight = vh,
            videoRect = rect,
            scale = 1f,
            panX = 0f,
            panY = 0f,
        )
        assertEquals(0f, tlX, 0.001f)
        assertEquals(0f, tlY, 0.001f)

        val (brX, brY) = ViewportTransform.screenToNormalizedVideo(
            touchX = rect.left + rect.width,
            touchY = rect.top + rect.height,
            viewportWidth = vw,
            viewportHeight = vh,
            videoRect = rect,
            scale = 1f,
            panX = 0f,
            panY = 0f,
        )
        assertEquals(1f, brX, 0.001f)
        assertEquals(1f, brY, 0.001f)
    }
}
