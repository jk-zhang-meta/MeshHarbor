package fans.itachi.meshharbor.ui.screens

import android.app.Activity
import android.content.pm.ActivityInfo
import android.graphics.SurfaceTexture
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Brush
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Flare
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.ScreenRotation
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.ZoomIn
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import fans.itachi.meshharbor.core.AnnotateCommand
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.rc.H264SurfaceDecoder
import fans.itachi.meshharbor.rc.ViewportTransform
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

private enum class ViewerTool {
    BROWSE_ZOOM,
    LASER,
    CIRCLE,
    STROKE,
}

private data class LocalAnnotation(
    val id: Long,
    val kind: String,
    val colorHex: String,
    val points: List<Pair<Float, Float>>,
    val createdAtMs: Long,
    val ttlMs: Long,
)

private val ANNOTATE_COLORS = listOf(
    "#FF3B30" to Color(0xFFFF3B30),
    "#FFCC00" to Color(0xFFFFCC00),
    "#34C759" to Color(0xFF34C759),
    "#007AFF" to Color(0xFF007AFF),
)

/**
 * Pure View-Only Meeting-Style PC Screen Viewer.
 *
 * Strictly NEVER sends keyboard, mouse, or touch input events to the PC!
 * Supports:
 * - Hardware H.264 decoding onto a TextureView.
 * - Silky 1.0x–5.0x pinch-to-zoom, pan, double-tap 1x <-> 2.5x zoom toggle.
 * - Portrait/Landscape toggle and explicit Audio toggle.
 * - Live meeting annotations (Laser / Circle / Freehand Stroke / Clear) mapped cleanly
 *   through the inverse zoom/pan/letterbox matrix to normalized `0.0..=1.0` coordinates,
 *   rendered with glowing auto-fade local echo and sent over `rcViewerAnnotate`.
 */
@Composable
fun ScreenViewerScreen(
    core: MeshHarborCore,
    agentId: String,
    deviceName: String,
    shareGrantId: String? = null,
    onClose: () -> Unit,
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val activity = context as? Activity
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val viewerState by core.remoteViewerState.collectAsState()

    var activeTool by remember { mutableStateOf(ViewerTool.BROWSE_ZOOM) }
    var selectedColorHex by remember { mutableStateOf("#FF3B30") }
    var isLandscape by remember { mutableStateOf(false) }
    var hudVisible by remember { mutableStateOf(true) }

    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var scale by remember { mutableFloatStateOf(1f) }
    var panX by remember { mutableFloatStateOf(0f) }
    var panY by remember { mutableFloatStateOf(0f) }

    val annotations = remember { mutableStateListOf<LocalAnnotation>() }
    var inProgressPoints by remember { mutableStateOf<List<Pair<Float, Float>>>(emptyList()) }
    val cancelAnnotationDrag = remember { AtomicBoolean(false) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var nextAnnotId by remember { mutableLongStateOf(1L) }
    var lastLaserSentMs by remember { mutableLongStateOf(0L) }

    val decoder = remember {
        H264SurfaceDecoder(
            onVideoMetrics = { w, h, fps -> core.updateRemoteViewerVideoMeta(w, h, fps) },
            onError = { err -> core.appendLog("WARN", "ViewerDecoder", err) },
            onKeyframeNeeded = { core.rcViewerRequestKeyframe() },
            onDecoderModeChanged = { isSw -> core.updateRemoteViewerDecoderMode(isSw) },
        )
    }

    // Cancel in-progress annotation drag on lifecycle pause/stop and request IDR on foreground resume.
    DisposableEffect(lifecycleOwner) {
        var wasPaused = false
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> {
                    wasPaused = true
                    cancelAnnotationDrag.set(true)
                    inProgressPoints = emptyList()
                }
                Lifecycle.Event.ON_RESUME -> {
                    if (wasPaused) {
                        wasPaused = false
                        decoder.requestKeyframeRecovery()
                    }
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    // Start viewer session & attach owner-scoped native H.264 frame listener (P1-16).
    // Captures `sessionId` + `ownerToken` so delayed teardown of Viewer A NEVER kills Viewer B!
    DisposableEffect(agentId, shareGrantId) {
        val ownerToken = core.allocateViewerOwnerToken()
        val sessionIdRef = AtomicReference<String?>(null)
        core.setVideoFrameListenerForOwner(ownerToken) { annexB, ptsUs, isKeyframe ->
            decoder.submitFrame(annexB, ptsUs, isKeyframe)
        }
        core.launchRemoteViewerStart(
            ownerToken = ownerToken,
            targetAgentId = agentId,
            targetName = deviceName,
            audioEnabled = false,
            shareGrantId = shareGrantId,
            onSessionStarted = { sid -> sessionIdRef.set(sid) },
        )
        onDispose {
            core.setVideoFrameListenerForOwner(ownerToken, null)
            decoder.release()
            activity?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            // Serialized & session-scoped NonCancellable teardown (P1-16).
            core.stopRemoteViewerAsync(
                sessionId = sessionIdRef.get(),
                ownerToken = ownerToken,
            )
        }
    }

    // Auto-fade ticker at ~30fps only while annotations are present
    LaunchedEffect(annotations.size) {
        while (annotations.isNotEmpty()) {
            nowMs = System.currentTimeMillis()
            annotations.removeAll { nowMs - it.createdAtMs > it.ttlMs }
            delay(33L)
        }
    }

    val videoRect = remember(viewportSize, viewerState.videoWidth, viewerState.videoHeight) {
        ViewportTransform.computeFittedVideoRect(
            viewportWidth = viewportSize.width.toFloat(),
            viewportHeight = viewportSize.height.toFloat(),
            videoWidth = viewerState.videoWidth,
            videoHeight = viewerState.videoHeight,
        )
    }

    // Re-clamp pan offsets cleanly whenever orientation or remote resolution changes (K-05).
    LaunchedEffect(viewportSize, videoRect) {
        if (viewportSize.width > 0 && viewportSize.height > 0) {
            val (clampedX, clampedY) = ViewportTransform.clampPan(
                panX = panX,
                panY = panY,
                scale = scale,
                viewportWidth = viewportSize.width.toFloat(),
                viewportHeight = viewportSize.height.toFloat(),
                videoRect = videoRect,
            )
            panX = clampedX
            panY = clampedY
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .onSizeChanged { viewportSize = it },
    ) {
        // Video + local annotation overlay share the exact same zoom/pan graphicsLayer
        // and the exact same letterboxed `videoRect` coordinate frame so landscape PC video
        // is NEVER stretched in portrait and laser/circle annotations land pixel-accurately.
        Box(
            modifier = Modifier
                .fillMaxSize()
                .graphicsLayer {
                    scaleX = scale
                    scaleY = scale
                    translationX = panX
                    translationY = panY
                },
        ) {
            val textureModifier = if (viewportSize.width > 0 && viewportSize.height > 0) {
                Modifier.layout { measurable, constraints ->
                    val fittedW = videoRect.width.roundToInt().coerceIn(1, constraints.maxWidth.coerceAtLeast(1))
                    val fittedH = videoRect.height.roundToInt().coerceIn(1, constraints.maxHeight.coerceAtLeast(1))
                    val placeable = measurable.measure(Constraints.fixed(fittedW, fittedH))
                    layout(constraints.maxWidth, constraints.maxHeight) {
                        placeable.place(
                            x = videoRect.left.roundToInt(),
                            y = videoRect.top.roundToInt(),
                        )
                    }
                }
            } else {
                Modifier.fillMaxSize()
            }

            AndroidView(
                modifier = textureModifier,
                factory = { ctx ->
                    TextureView(ctx).apply {
                        isOpaque = true
                        surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                            private var attachedSurface: Surface? = null

                            override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                                val surf = Surface(st)
                                attachedSurface = surf
                                decoder.attachSurface(surf)
                            }

                            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {
                                // Rotation / viewport resize: ask for a clean IDR so surface scaling snaps crisply.
                                decoder.requestKeyframeRecovery()
                            }

                            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                                decoder.detachSurface()
                                attachedSurface?.release()
                                attachedSurface = null
                                return true
                            }

                            override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
                        }
                    }
                },
            )

            // Local meeting annotation echo canvas (purely visual, aligned with videoRect)
            Canvas(modifier = Modifier.fillMaxSize()) {
                val tNow = nowMs
                for (item in annotations) {
                    val elapsed = (tNow - item.createdAtMs).coerceAtLeast(0L)
                    val remainingFrac = (1f - elapsed.toFloat() / item.ttlMs.toFloat()).coerceIn(0f, 1f)
                    val alpha = (remainingFrac * 1.4f).coerceIn(0f, 1f)
                    val color = parseHexColor(item.colorHex)
                    drawAnnotationItem(item.kind, color, alpha, item.points, videoRect)
                }
                if (inProgressPoints.isNotEmpty() && activeTool != ViewerTool.BROWSE_ZOOM) {
                    val kind = when (activeTool) {
                        ViewerTool.LASER -> "laser"
                        ViewerTool.CIRCLE -> "circle"
                        ViewerTool.STROKE -> "stroke"
                        ViewerTool.BROWSE_ZOOM -> "laser"
                    }
                    drawAnnotationItem(kind, parseHexColor(selectedColorHex), 1f, inProgressPoints, videoRect)
                }
            }
        }

        // Gesture capture layer:
        // - In BROWSE_ZOOM: pinch 1x..5x, drag pan, double-tap 1x <-> 2.5x, single tap toggles HUD
        // - In LASER / CIRCLE / STROKE: 2-finger pinch still zooms; 1-finger annotates through inverse matrix!
        Box(
            modifier = Modifier
                .fillMaxSize()
                .pointerInput(activeTool, viewportSize, videoRect) {
                    if (activeTool == ViewerTool.BROWSE_ZOOM) {
                        detectTapGestures(
                            onTap = { hudVisible = !hudVisible },
                            onDoubleTap = { tapOffset ->
                                if (scale > 1.25f) {
                                    scale = 1f
                                    panX = 0f
                                    panY = 0f
                                } else {
                                    val targetScale = 2.5f
                                    val cx = viewportSize.width * 0.5f
                                    val cy = viewportSize.height * 0.5f
                                    val rawPanX = (cx - tapOffset.x) * (targetScale - 1f)
                                    val rawPanY = (cy - tapOffset.y) * (targetScale - 1f)
                                    val (clampedX, clampedY) = ViewportTransform.clampPan(
                                        rawPanX,
                                        rawPanY,
                                        targetScale,
                                        viewportSize.width.toFloat(),
                                        viewportSize.height.toFloat(),
                                        videoRect,
                                    )
                                    scale = targetScale
                                    panX = clampedX
                                    panY = clampedY
                                }
                            },
                        )
                    }
                }
                .pointerInput(activeTool, selectedColorHex, viewportSize, videoRect) {
                    awaitEachGesture {
                        val firstDown = awaitFirstDown(requireUnconsumed = false)
                        cancelAnnotationDrag.set(false)
                        val pts = mutableListOf<Pair<Float, Float>>()
                        var multiTouchUsed = false

                        if (activeTool != ViewerTool.BROWSE_ZOOM) {
                            val norm = ViewportTransform.screenToNormalizedVideo(
                                touchX = firstDown.position.x,
                                touchY = firstDown.position.y,
                                viewportWidth = viewportSize.width.toFloat(),
                                viewportHeight = viewportSize.height.toFloat(),
                                videoRect = videoRect,
                                scale = scale,
                                panX = panX,
                                panY = panY,
                            )
                            pts.add(norm)
                            inProgressPoints = pts.toList()
                            if (activeTool == ViewerTool.LASER) {
                                val cmd = AnnotateCommand(kind = "laser", color = selectedColorHex, points = listOf(norm), ttlMs = 1800)
                                core.rcViewerAnnotate(cmd)
                                lastLaserSentMs = System.currentTimeMillis()
                            }
                        }

                        while (true) {
                            val event = awaitPointerEvent()
                            if (cancelAnnotationDrag.get()) {
                                pts.clear()
                                inProgressPoints = emptyList()
                                break
                            }
                            val pressed = event.changes.filter { it.pressed }
                            if (pressed.isEmpty()) break

                            if (pressed.size >= 2 || activeTool == ViewerTool.BROWSE_ZOOM) {
                                if (pressed.size >= 2) {
                                    multiTouchUsed = true
                                    inProgressPoints = emptyList()
                                }
                                val zoomChange = event.calculateZoom()
                                val panChange = event.calculatePan()
                                if (zoomChange != 1f || panChange != Offset.Zero) {
                                    val nextScale = (scale * zoomChange).coerceIn(1f, 5f)
                                    val (clampedX, clampedY) = ViewportTransform.clampPan(
                                        panX + panChange.x,
                                        panY + panChange.y,
                                        nextScale,
                                        viewportSize.width.toFloat(),
                                        viewportSize.height.toFloat(),
                                        videoRect,
                                    )
                                    scale = nextScale
                                    panX = clampedX
                                    panY = clampedY
                                    event.changes.forEach { it.consume() }
                                }
                            } else if (!multiTouchUsed && activeTool != ViewerTool.BROWSE_ZOOM) {
                                val ch = pressed.first()
                                ch.consume()
                                val norm = ViewportTransform.screenToNormalizedVideo(
                                    touchX = ch.position.x,
                                    touchY = ch.position.y,
                                    viewportWidth = viewportSize.width.toFloat(),
                                    viewportHeight = viewportSize.height.toFloat(),
                                    videoRect = videoRect,
                                    scale = scale,
                                    panX = panX,
                                    panY = panY,
                                )
                                when (activeTool) {
                                    ViewerTool.LASER -> {
                                        pts.clear()
                                        pts.add(norm)
                                        inProgressPoints = pts.toList()
                                        val t = System.currentTimeMillis()
                                        if (t - lastLaserSentMs >= 33L) {
                                            lastLaserSentMs = t
                                            core.rcViewerAnnotate(
                                                AnnotateCommand(kind = "laser", color = selectedColorHex, points = listOf(norm), ttlMs = 1800),
                                            )
                                        }
                                    }
                                    ViewerTool.CIRCLE -> {
                                        if (pts.size == 1) pts.add(norm) else pts[1] = norm
                                        inProgressPoints = pts.toList()
                                    }
                                    ViewerTool.STROKE -> {
                                        val prev = pts.lastOrNull()
                                        if (prev == null || hypot((norm.first - prev.first).toDouble(), (norm.second - prev.second).toDouble()) >= 0.008) {
                                            pts.add(norm)
                                            inProgressPoints = pts.toList()
                                        }
                                    }
                                    ViewerTool.BROWSE_ZOOM -> Unit
                                }
                            }
                        }

                        // Gesture lifted — finalize & transmit annotation
                        if (!cancelAnnotationDrag.get() && !multiTouchUsed && activeTool != ViewerTool.BROWSE_ZOOM && pts.isNotEmpty()) {
                            val finalPoints = when (activeTool) {
                                ViewerTool.LASER -> listOf(pts.last())
                                ViewerTool.CIRCLE -> buildCirclePoints(pts)
                                ViewerTool.STROKE -> downsamplePoints(pts, 64)
                                ViewerTool.BROWSE_ZOOM -> emptyList()
                            }
                            val kind = when (activeTool) {
                                ViewerTool.LASER -> "laser"
                                ViewerTool.CIRCLE -> "circle"
                                ViewerTool.STROKE -> "stroke"
                                ViewerTool.BROWSE_ZOOM -> "laser"
                            }
                            val ttl = if (activeTool == ViewerTool.LASER) 2000 else 4500
                            val now = System.currentTimeMillis()
                            nowMs = now
                            annotations.add(
                                LocalAnnotation(
                                    id = nextAnnotId++,
                                    kind = kind,
                                    colorHex = selectedColorHex,
                                    points = finalPoints,
                                    createdAtMs = now,
                                    ttlMs = ttl.toLong(),
                                ),
                            )
                            core.rcViewerAnnotate(
                                AnnotateCommand(kind = kind, color = selectedColorHex, points = finalPoints, ttlMs = ttl),
                            )
                        }
                        inProgressPoints = emptyList()
                    }
                },
        )

        // Waiting for first frame overlay
        if (viewerState.videoWidth == 0) {
            Column(
                modifier = Modifier.align(Alignment.Center),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                CircularProgressIndicator(color = Color.White, strokeWidth = 2.5.dp, modifier = Modifier.size(32.dp))
                Text(
                    text = viewerState.lastError ?: strings.waitingFirstFrame,
                    color = Color.White.copy(alpha = 0.85f),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }

        // Top Floating Glass HUD
        if (hudVisible) {
            Surface(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                shape = RoundedCornerShape(18.dp),
                color = Color(0xCC1C1C1E),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = strings.close, tint = Color.White)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = deviceName,
                            color = Color.White,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(
                                imageVector = Icons.Rounded.Visibility,
                                contentDescription = null,
                                tint = Color(0xFF34C759),
                                modifier = Modifier.size(13.dp),
                            )
                            val meta = buildString {
                                append(strings.viewOnlyBadge)
                                if (viewerState.videoWidth > 0) {
                                    append(" · ${viewerState.videoWidth}×${viewerState.videoHeight}")
                                }
                                if (viewerState.fps > 0) {
                                    append(" · ${viewerState.fps}fps")
                                }
                                if (viewerState.usingSoftwareDecoder) {
                                    append(" · ${strings.decoderSoftwareBadge}")
                                }
                                if (scale > 1.05f) {
                                    append(" · ${String.format("%.1fx", scale)}")
                                }
                            }
                            Text(
                                text = meta,
                                color = Color.White.copy(alpha = 0.72f),
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    // Portrait / Landscape toggle
                    IconButton(
                        onClick = {
                            isLandscape = !isLandscape
                            activity?.requestedOrientation = if (isLandscape) {
                                ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
                            } else {
                                ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
                            }
                        },
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ScreenRotation,
                            contentDescription = "Rotate",
                            tint = Color.White,
                        )
                    }
                }
            }
        }

        // Bottom Floating Meeting Annotation Toolbar
        if (hudVisible) {
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .navigationBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 12.dp),
                shape = RoundedCornerShape(22.dp),
                color = Color(0xD91C1C1E),
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        ToolChip(
                            icon = Icons.Rounded.ZoomIn,
                            label = strings.modeBrowseZoom,
                            selected = activeTool == ViewerTool.BROWSE_ZOOM,
                            onClick = { activeTool = ViewerTool.BROWSE_ZOOM },
                        )
                        ToolChip(
                            icon = Icons.Rounded.Flare,
                            label = strings.toolLaser,
                            selected = activeTool == ViewerTool.LASER,
                            onClick = { activeTool = ViewerTool.LASER },
                        )
                        ToolChip(
                            icon = Icons.Rounded.RadioButtonUnchecked,
                            label = strings.toolCircle,
                            selected = activeTool == ViewerTool.CIRCLE,
                            onClick = { activeTool = ViewerTool.CIRCLE },
                        )
                        ToolChip(
                            icon = Icons.Rounded.Brush,
                            label = strings.toolStroke,
                            selected = activeTool == ViewerTool.STROKE,
                            onClick = { activeTool = ViewerTool.STROKE },
                        )
                    }

                    if (activeTool != ViewerTool.BROWSE_ZOOM) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            ANNOTATE_COLORS.forEach { (hex, color) ->
                                val isSel = selectedColorHex == hex
                                Box(
                                    modifier = Modifier
                                        .size(if (isSel) 28.dp else 24.dp)
                                        .clip(CircleShape)
                                        .background(color)
                                        .border(
                                            width = if (isSel) 2.5.dp else 1.dp,
                                            color = if (isSel) Color.White else Color.White.copy(alpha = 0.4f),
                                            shape = CircleShape,
                                        )
                                        .clickable { selectedColorHex = hex },
                                )
                            }
                            Spacer(Modifier.width(4.dp))
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = Color.White.copy(alpha = 0.14f),
                                modifier = Modifier.clickable {
                                    annotations.clear()
                                    inProgressPoints = emptyList()
                                    core.rcViewerAnnotate(
                                        AnnotateCommand(kind = "clear", color = selectedColorHex, points = emptyList(), ttlMs = 1000),
                                    )
                                },
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Icon(Icons.Rounded.DeleteSweep, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                                    Text(strings.toolClear, color = Color.White, style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ToolChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = if (selected) Color(0xFF0A84FF) else Color.White.copy(alpha = 0.10f),
        modifier = Modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Icon(icon, contentDescription = label, tint = Color.White, modifier = Modifier.size(16.dp))
            Text(
                text = label,
                color = Color.White,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            )
        }
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawAnnotationItem(
    kind: String,
    color: Color,
    alpha: Float,
    points: List<Pair<Float, Float>>,
    videoRect: fans.itachi.meshharbor.rc.VideoRect,
) {
    if (points.isEmpty()) return
    when (kind) {
        "laser" -> {
            val (px, py) = ViewportTransform.normalizedVideoToUnscaled(points.last().first, points.last().second, videoRect)
            drawCircle(color = color.copy(alpha = alpha * 0.28f), radius = 34f, center = Offset(px, py))
            drawCircle(color = color.copy(alpha = alpha * 0.65f), radius = 16f, center = Offset(px, py))
            drawCircle(color = Color.White.copy(alpha = alpha), radius = 6f, center = Offset(px, py))
        }
        "circle" -> {
            if (points.size == 2) {
                val (x1, y1) = ViewportTransform.normalizedVideoToUnscaled(points[0].first, points[0].second, videoRect)
                val (x2, y2) = ViewportTransform.normalizedVideoToUnscaled(points[1].first, points[1].second, videoRect)
                val left = min(x1, x2)
                val top = min(y1, y2)
                val w = abs(x2 - x1).coerceAtLeast(16f)
                val h = abs(y2 - y1).coerceAtLeast(16f)
                drawOval(
                    color = color.copy(alpha = alpha * 0.35f),
                    topLeft = Offset(left, top),
                    size = Size(w, h),
                    style = Stroke(width = 12f),
                )
                drawOval(
                    color = color.copy(alpha = alpha),
                    topLeft = Offset(left, top),
                    size = Size(w, h),
                    style = Stroke(width = 5f),
                )
            } else {
                drawPolylineGlow(color, alpha, points, videoRect)
            }
        }
        else -> drawPolylineGlow(color, alpha, points, videoRect)
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawPolylineGlow(
    color: Color,
    alpha: Float,
    points: List<Pair<Float, Float>>,
    videoRect: fans.itachi.meshharbor.rc.VideoRect,
) {
    if (points.size == 1) {
        val (px, py) = ViewportTransform.normalizedVideoToUnscaled(points[0].first, points[0].second, videoRect)
        drawCircle(color = color.copy(alpha = alpha), radius = 7f, center = Offset(px, py))
        return
    }
    val path = Path()
    points.forEachIndexed { idx, (nx, ny) ->
        val (px, py) = ViewportTransform.normalizedVideoToUnscaled(nx, ny, videoRect)
        if (idx == 0) path.moveTo(px, py) else path.lineTo(px, py)
    }
    drawPath(
        path = path,
        color = color.copy(alpha = alpha * 0.32f),
        style = Stroke(width = 14f, cap = StrokeCap.Round, join = StrokeJoin.Round),
    )
    drawPath(
        path = path,
        color = color.copy(alpha = alpha),
        style = Stroke(width = 5f, cap = StrokeCap.Round, join = StrokeJoin.Round),
    )
}

private fun buildCirclePoints(raw: List<Pair<Float, Float>>): List<Pair<Float, Float>> {
    if (raw.size < 2) return raw
    val p0 = raw.first()
    val p1 = raw.last()
    val cx = (p0.first + p1.first) * 0.5f
    val cy = (p0.second + p1.second) * 0.5f
    val rx = (abs(p1.first - p0.first) * 0.5f).coerceAtLeast(0.025f)
    val ry = (abs(p1.second - p0.second) * 0.5f).coerceAtLeast(0.025f)
    val segments = 32
    return (0..segments).map { i ->
        val angle = (2.0 * Math.PI * i / segments)
        val x = (cx + rx * cos(angle).toFloat()).coerceIn(0f, 1f)
        val y = (cy + ry * sin(angle).toFloat()).coerceIn(0f, 1f)
        x to y
    }
}

private fun downsamplePoints(points: List<Pair<Float, Float>>, maxCount: Int): List<Pair<Float, Float>> {
    if (points.size <= maxCount) return points
    val out = ArrayList<Pair<Float, Float>>(maxCount)
    val step = (points.size - 1).toFloat() / (maxCount - 1).toFloat()
    for (i in 0 until maxCount) {
        out.add(points[(i * step).toInt().coerceIn(0, points.lastIndex)])
    }
    return out
}

private fun parseHexColor(hex: String): Color = when (hex.uppercase()) {
    "#FF3B30" -> Color(0xFFFF3B30)
    "#FFCC00" -> Color(0xFFFFCC00)
    "#34C759" -> Color(0xFF34C759)
    "#007AFF" -> Color(0xFF007AFF)
    else -> Color(0xFFFF3B30)
}
