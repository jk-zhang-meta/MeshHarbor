package fans.itachi.meshharbor.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Path
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import fans.itachi.meshharbor.MeshHarborApplication
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.hypot

/**
 * Attended remote-control input injector for Android.
 *
 * Security & Reliability Invariants:
 * 1. ONLY executes input when `core.remoteHostState.value.active && allowInput` is true.
 * 2. Serializes all `dispatchGesture` calls through a sequential queue awaiting completion
 *    callbacks so concurrent arrivals NEVER cancel an active tap, drag, or scroll!
 * 3. Maps MeshHarbor `InputMsg` JSON (`mouse_move`, `mouse_button`, `mouse_release`,
 *    `mouse_wheel`, `touch`, `key`, `key_text`) cleanly to Android gestures, global nav
 *    actions, and focused-node text editing.
 */
class MeshHarborAccessibilityService : AccessibilityService() {

    companion object {
        private const val TAG = "MeshHarborA11y"
        private const val DRAG_THRESHOLD_PX = 16f
        private const val LONG_PRESS_MS = 450L
        private const val GESTURE_TIMEOUT_MS = 1800L

        // USB HID usage page 0x07 constants (matching MeshHarbor InputMsg)
        private const val HID_A = 0x04
        private const val HID_C = 0x06
        private const val HID_N = 0x11
        private const val HID_V = 0x19
        private const val HID_X = 0x1B
        private const val HID_Z = 0x1D
        private const val HID_ENTER = 0x28
        private const val HID_ESC = 0x29
        private const val HID_BACKSPACE = 0x2A
        private const val HID_TAB = 0x2B
        private const val HID_HOME = 0x4A
        private const val HID_DELETE = 0x4C
        private const val HID_RIGHT = 0x4F
        private const val HID_LEFT = 0x50
        private const val HID_DOWN = 0x51
        private const val HID_UP = 0x52

        // Modifier bits matching ui/src/composables/touchControls.ts modsOf()
        private const val MOD_CTRL = 1
        private const val MOD_SHIFT = 2
        private const val MOD_ALT = 4
        private const val MOD_META = 8
        private const val MAX_UNDO_STACK = 20
    }

    private val core get() = MeshHarborApplication.instance.core
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private sealed class ActionItem {
        abstract val epoch: Long

        data class Gesture(val description: GestureDescription, override val epoch: Long) : ActionItem()
        data class GlobalNav(val action: Int, override val epoch: Long) : ActionItem()
        data class TextInsert(val text: String, override val epoch: Long) : ActionItem()
        data class SpecialKey(val code: Int, val mods: Int, override val epoch: Long) : ActionItem()
    }

    private data class EditorIdentity(
        val windowId: Int,
        val packageName: String,
        val className: String,
        val viewIdResourceName: String?,
        val uniqueId: String?,
        val nodeHash: Int,
    )

    private val actionQueue = Channel<ActionItem>(capacity = 128)
    private val executionEpoch = AtomicLong(0L)
    private var activeGestureDeferred: CompletableDeferred<Boolean>? = null

    private var lastNormX = 0.5f
    private var lastNormY = 0.5f
    private var activeInputGen = 0L

    private var leftButtonDown = false
    private var leftDownTimeMs = 0L
    private val leftDragPoints = mutableListOf<Pair<Float, Float>>()

    private val activeTouches = mutableMapOf<Int, MutableList<Pair<Float, Float>>>()
    private val undoStack = ArrayDeque<Pair<String, Int>>(MAX_UNDO_STACK)
    private var undoEditorKey: EditorIdentity? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        core.setAccessibilityConnected(true)
        core.setRemoteInputListener(::handleRemoteInputJson)
        core.appendLog("INFO", TAG, "Accessibility service connected")

        scope.launch {
            var wasInputAllowed = false
            core.remoteHostState.collect { host ->
                val inputAllowed = host.active && host.allowInput
                if (wasInputAllowed && !inputAllowed) {
                    cancelActivePointerState()
                }
                wasInputAllowed = inputAllowed
            }
        }

        scope.launch {
            for (item in actionQueue) {
                executeSerialized(item)
            }
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Intentionally passive — we only perform actions explicitly driven by attended remote host input.
    }

    override fun onInterrupt() = Unit

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        cancelActivePointerState()
        core.setRemoteInputListener(null)
        core.setAccessibilityConnected(false)
        core.appendLog("INFO", TAG, "Accessibility service unbound")
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        cancelActivePointerState()
        core.setRemoteInputListener(null)
        core.setAccessibilityConnected(false)
        actionQueue.close()
        scope.cancel()
        super.onDestroy()
    }

    private fun cancelActivePointerState() {
        // CRITICAL: Advance execution epoch and drain queued actions so previously queued
        // gestures/edits CANNOT execute after input_cancel, session switch, revocation, or stop.
        executionEpoch.incrementAndGet()
        while (actionQueue.tryReceive().isSuccess) {
            // Drain stale items immediately.
        }
        activeGestureDeferred?.complete(false)
        activeGestureDeferred = null

        // Cancel stuck drag/touch state cleanly; NEVER synthesize a drag-executing release.
        leftButtonDown = false
        leftDownTimeMs = 0L
        leftDragPoints.clear()
        activeTouches.clear()
        undoStack.clear()
        undoEditorKey = null
    }

    private fun handleRemoteInputJson(inputJson: String) {
        val obj = try {
            JSONObject(inputJson)
        } catch (t: Throwable) {
            core.appendLog("WARN", TAG, "Failed to parse InputMsg: ${t.message}")
            return
        }
        val type = obj.optString("t")
        val gen = obj.optLong("gen", 0L)

        // Fence already-queued actions immediately on unconditional local cancels
        // (host_stopped, session_ended, permission_revoked, accessibility_revoked)
        // even before the Main-dispatcher coroutine runs.
        if (type == "input_cancel" && gen == 0L) {
            executionEpoch.incrementAndGet()
        }

        scope.launch {
            try {
                if (type == "input_cancel") {
                    // Bypass active/permission guard so permission revocation or session teardown
                    // ALWAYS cleans up stuck state, while fencing stale cancels from older sessions.
                    if (gen == 0L || gen >= activeInputGen) {
                        cancelActivePointerState()
                        if (gen > activeInputGen) {
                            activeInputGen = gen
                        }
                    }
                    return@launch
                }

                val host = core.remoteHostState.value
                if (!host.active || !host.allowInput) {
                    cancelActivePointerState()
                    return@launch
                }

                if (gen > 0L) {
                    if (gen < activeInputGen) return@launch
                    if (gen > activeInputGen) {
                        cancelActivePointerState()
                        activeInputGen = gen
                    }
                }

                when (type) {
                    "mouse_move" -> onMouseMove(
                        x = obj.optDouble("x", lastNormX.toDouble()).toFloat().coerceIn(0f, 1f),
                        y = obj.optDouble("y", lastNormY.toDouble()).toFloat().coerceIn(0f, 1f),
                    )
                    "mouse_button" -> onMouseButton(
                        btn = obj.optString("btn", "left"),
                        down = obj.optBoolean("down", false),
                        x = obj.optDouble("x", lastNormX.toDouble()).toFloat().coerceIn(0f, 1f),
                        y = obj.optDouble("y", lastNormY.toDouble()).toFloat().coerceIn(0f, 1f),
                    )
                    "mouse_press" -> onMousePress(obj.optString("btn", "left"))
                    "mouse_release" -> onMouseRelease(obj.optString("btn", "left"))
                    "mouse_wheel" -> onMouseWheel(
                        dx = obj.optDouble("dx", 0.0).toFloat(),
                        dy = obj.optDouble("dy", 0.0).toFloat(),
                        mode = obj.optString("mode", "pixel"),
                    )
                    "touch" -> onTouch(
                        id = obj.optInt("id", 0),
                        phase = obj.optString("phase", "end"),
                        x = obj.optDouble("x", 0.5).toFloat().coerceIn(0f, 1f),
                        y = obj.optDouble("y", 0.5).toFloat().coerceIn(0f, 1f),
                    )
                    "key" -> onKey(
                        code = obj.optInt("code", 0),
                        down = obj.optBoolean("down", false),
                        mods = obj.optInt("mods", 0),
                    )
                    "key_text" -> {
                        val text = obj.optString("text", "")
                        if (text.isNotEmpty()) {
                            actionQueue.trySend(ActionItem.TextInsert(text, executionEpoch.get()))
                        }
                    }
                }
            } catch (t: Throwable) {
                core.appendLog("WARN", TAG, "Failed to handle InputMsg: ${t.message}")
            }
        }
    }

    private fun screenSizePx(): Pair<Float, Float> {
        val wm = getSystemService(WindowManager::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wm != null) {
            val b = wm.currentWindowMetrics.bounds
            b.width().toFloat().coerceAtLeast(1f) to b.height().toFloat().coerceAtLeast(1f)
        } else {
            val dm = resources.displayMetrics
            dm.widthPixels.toFloat().coerceAtLeast(1f) to dm.heightPixels.toFloat().coerceAtLeast(1f)
        }
    }

    private fun normToPx(nx: Float, ny: Float): Pair<Float, Float> {
        val (w, h) = screenSizePx()
        val px = (nx.coerceIn(0f, 1f) * (w - 1f)).coerceIn(1f, w - 2f)
        val py = (ny.coerceIn(0f, 1f) * (h - 1f)).coerceIn(1f, h - 2f)
        return px to py
    }

    private fun onMouseMove(x: Float, y: Float) {
        lastNormX = x
        lastNormY = y
        if (leftButtonDown) {
            val pt = normToPx(x, y)
            val prev = leftDragPoints.lastOrNull()
            if (prev == null || hypot((pt.first - prev.first).toDouble(), (pt.second - prev.second).toDouble()) >= 4.0) {
                if (leftDragPoints.size < 64) {
                    leftDragPoints.add(pt)
                } else {
                    leftDragPoints[leftDragPoints.lastIndex] = pt
                }
            }
        }
    }

    private fun onMouseButton(btn: String, down: Boolean, x: Float, y: Float) {
        lastNormX = x
        lastNormY = y
        when (btn) {
            "left" -> {
                if (down) {
                    leftButtonDown = true
                    leftDownTimeMs = System.currentTimeMillis()
                    leftDragPoints.clear()
                    leftDragPoints.add(normToPx(x, y))
                } else if (leftButtonDown) {
                    leftButtonDown = false
                    val endPt = normToPx(x, y)
                    if (leftDragPoints.isEmpty()) {
                        leftDragPoints.add(endPt)
                    } else {
                        leftDragPoints.add(endPt)
                    }
                    val heldMs = (System.currentTimeMillis() - leftDownTimeMs).coerceAtLeast(20L)
                    dispatchPointerPath(leftDragPoints.toList(), heldMs)
                    leftDragPoints.clear()
                }
            }
            "right", "back" -> {
                if (!down) {
                    actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_BACK, executionEpoch.get()))
                }
            }
            "middle" -> {
                if (!down) {
                    actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_HOME, executionEpoch.get()))
                }
            }
        }
    }

    private fun onMousePress(btn: String) {
        if (btn == "left") {
            onMouseButton("left", down = true, x = lastNormX, y = lastNormY)
        }
    }

    private fun onMouseRelease(btn: String) {
        when (btn) {
            "left" -> {
                if (leftButtonDown) {
                    leftButtonDown = false
                    val heldMs = (System.currentTimeMillis() - leftDownTimeMs).coerceAtLeast(20L)
                    if (leftDragPoints.isNotEmpty()) {
                        dispatchPointerPath(leftDragPoints.toList(), heldMs)
                    }
                    leftDragPoints.clear()
                }
            }
            "right", "back" -> actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_BACK, executionEpoch.get()))
            "middle" -> actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_HOME, executionEpoch.get()))
        }
    }

    private fun onMouseWheel(dx: Float, dy: Float, mode: String) {
        val (w, h) = screenSizePx()
        val scale = when (mode) {
            "page" -> h * 0.45f
            "line" -> 96f
            else -> 1.8f
        }
        val deltaX = (-dx * scale).coerceIn(-w * 0.45f, w * 0.45f)
        val deltaY = (-dy * scale).coerceIn(-h * 0.45f, h * 0.45f)
        if (hypot(deltaX.toDouble(), deltaY.toDouble()) < 8.0) return

        val (rawCx, rawCy) = normToPx(lastNormX, lastNormY)
        // Keep swipe anchor away from system edge-back gesture insets
        val cx = rawCx.coerceIn(w * 0.15f, w * 0.85f)
        val cy = rawCy.coerceIn(h * 0.15f, h * 0.85f)

        val endX = (cx + deltaX).coerceIn(w * 0.08f, w * 0.92f)
        val endY = (cy + deltaY).coerceIn(h * 0.08f, h * 0.92f)

        val path = Path().apply {
            moveTo(cx, cy)
            lineTo(endX, endY)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 180L)
        val desc = GestureDescription.Builder().addStroke(stroke).build()
        actionQueue.trySend(ActionItem.Gesture(desc, executionEpoch.get()))
    }

    private fun onTouch(id: Int, phase: String, x: Float, y: Float) {
        val pt = normToPx(x, y)
        when (phase) {
            "start" -> {
                activeTouches[id] = mutableListOf(pt)
            }
            "move" -> {
                val pts = activeTouches.getOrPut(id) { mutableListOf() }
                if (pts.size < 64) pts.add(pt) else pts[pts.lastIndex] = pt
            }
            "end" -> {
                val pts = activeTouches.remove(id) ?: mutableListOf(pt)
                pts.add(pt)
                dispatchPointerPath(pts, 120L)
            }
            "cancel" -> {
                activeTouches.remove(id)
            }
        }
    }

    private fun dispatchPointerPath(points: List<Pair<Float, Float>>, heldMs: Long) {
        if (points.isEmpty()) return
        val start = points.first()
        val end = points.last()
        val distance = hypot((end.first - start.first).toDouble(), (end.second - start.second).toDouble()).toFloat()

        val path = Path().apply {
            moveTo(start.first, start.second)
            if (distance >= DRAG_THRESHOLD_PX) {
                for (i in 1 until points.size) {
                    lineTo(points[i].first, points[i].second)
                }
            }
        }

        val durationMs = when {
            distance >= DRAG_THRESHOLD_PX -> heldMs.coerceIn(120L, 650L)
            heldMs >= LONG_PRESS_MS -> 550L
            else -> 45L
        }

        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
        val desc = GestureDescription.Builder().addStroke(stroke).build()
        actionQueue.trySend(ActionItem.Gesture(desc, executionEpoch.get()))
    }

    private fun onKey(code: Int, down: Boolean, mods: Int) {
        if (!down) return
        val epoch = executionEpoch.get()
        when {
            code == HID_ESC -> actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_BACK, epoch))
            // Reserve system Home for Meta+Enter so HID_HOME (0x4A) acts as an editor Home key.
            (mods and MOD_META) != 0 && code == HID_ENTER ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_HOME, epoch))
            (mods and MOD_ALT) != 0 && code == HID_TAB ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_RECENTS, epoch))
            (mods and MOD_META) != 0 && code == HID_N ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_NOTIFICATIONS, epoch))
            else -> actionQueue.trySend(ActionItem.SpecialKey(code, mods, epoch))
        }
    }

    private suspend fun executeSerialized(item: ActionItem) {
        if (item.epoch != executionEpoch.get()) return
        val host = core.remoteHostState.value
        if (!host.active || !host.allowInput) {
            cancelActivePointerState()
            return
        }

        when (item) {
            is ActionItem.GlobalNav -> {
                if (item.epoch != executionEpoch.get()) return
                performGlobalAction(item.action)
            }
            is ActionItem.Gesture -> {
                if (item.epoch != executionEpoch.get()) return
                val done = CompletableDeferred<Boolean>()
                activeGestureDeferred = done
                try {
                    val dispatched = dispatchGesture(
                        item.description,
                        object : GestureResultCallback() {
                            override fun onCompleted(gestureDescription: GestureDescription?) {
                                done.complete(item.epoch == executionEpoch.get())
                            }

                            override fun onCancelled(gestureDescription: GestureDescription?) {
                                done.complete(false)
                            }
                        },
                        null,
                    )
                    if (dispatched && item.epoch == executionEpoch.get()) {
                        withTimeoutOrNull(GESTURE_TIMEOUT_MS) { done.await() }
                    }
                } finally {
                    if (activeGestureDeferred === done) {
                        activeGestureDeferred = null
                    }
                }
            }
            is ActionItem.TextInsert -> {
                if (item.epoch != executionEpoch.get()) return
                injectTextIntoFocusedNode(item.text)
            }
            is ActionItem.SpecialKey -> {
                if (item.epoch != executionEpoch.get()) return
                handleSpecialKeyOnFocusedNode(item.code, item.mods)
            }
        }
    }

    private fun findEditableFocus(): AccessibilityNodeInfo? {
        val focused = findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable) return focused
        return focused
    }

    private fun editorIdentity(node: AccessibilityNodeInfo): EditorIdentity {
        val unique = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            node.uniqueId
        } else {
            null
        }
        return EditorIdentity(
            windowId = node.windowId,
            packageName = node.packageName?.toString().orEmpty(),
            className = node.className?.toString().orEmpty(),
            viewIdResourceName = node.viewIdResourceName,
            uniqueId = unique,
            nodeHash = node.hashCode(),
        )
    }

    private fun pushUndoSnapshot(node: AccessibilityNodeInfo, text: String, cursor: Int) {
        if (!node.isEditable || node.isPassword) {
            undoStack.clear()
            undoEditorKey = null
            return
        }
        val key = editorIdentity(node)
        if (undoEditorKey != key) {
            undoStack.clear()
            undoEditorKey = key
        }
        if (undoStack.lastOrNull()?.first == text) return
        if (undoStack.size >= MAX_UNDO_STACK) {
            undoStack.removeFirst()
        }
        undoStack.addLast(text to cursor)
    }

    private fun setNodeSelection(node: AccessibilityNodeInfo, start: Int, end: Int) {
        val selArgs = Bundle().apply {
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, start)
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, end)
        }
        node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
    }

    private fun setNodeTextAndCursor(node: AccessibilityNodeInfo, updated: String, cursor: Int): Boolean {
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated)
        }
        if (!node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
            return false
        }
        val clamped = cursor.coerceIn(0, updated.length)
        setNodeSelection(node, clamped, clamped)
        return true
    }

    private fun injectTextIntoFocusedNode(text: String) {
        val node = findEditableFocus() ?: return
        try {
            if (node.isEditable && node.actionList.any { it.id == AccessibilityNodeInfo.ACTION_SET_TEXT }) {
                val existing = node.text?.toString().orEmpty()
                val selStart = node.textSelectionStart.takeIf { it in 0..existing.length } ?: existing.length
                val selEnd = node.textSelectionEnd.takeIf { it in selStart..existing.length } ?: selStart
                val updated = existing.substring(0, selStart) + text + existing.substring(selEnd)
                if (setNodeTextAndCursor(node, updated, selStart + text.length)) {
                    pushUndoSnapshot(node, existing, selStart)
                    return
                }
            }

            // Clipboard paste fallback for non-standard text editors (WebView / Compose / games)
            val cm = getSystemService(ClipboardManager::class.java)
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("MeshHarborInput", text))
                node.performAction(AccessibilityNodeInfo.ACTION_PASTE)
            }
        } finally {
            @Suppress("DEPRECATION")
            node.recycle()
        }
    }

    private fun handleSpecialKeyOnFocusedNode(code: Int, mods: Int) {
        val node = findEditableFocus() ?: return
        try {
            val existing = node.text?.toString().orEmpty()
            val selStart = node.textSelectionStart.takeIf { it in 0..existing.length } ?: existing.length
            val selEnd = node.textSelectionEnd.takeIf { it in selStart..existing.length } ?: selStart
            val hasShift = (mods and MOD_SHIFT) != 0
            val hasCtrl = (mods and MOD_CTRL) != 0

            when {
                code == HID_BACKSPACE -> {
                    if (existing.isEmpty()) return
                    val updated: String
                    val newCursor: Int
                    if (selEnd > selStart) {
                        updated = existing.removeRange(selStart, selEnd)
                        newCursor = selStart
                    } else if (selStart > 0) {
                        updated = existing.removeRange(selStart - 1, selStart)
                        newCursor = selStart - 1
                    } else {
                        return
                    }
                    if (setNodeTextAndCursor(node, updated, newCursor)) {
                        pushUndoSnapshot(node, existing, selStart)
                    }
                }
                code == HID_DELETE -> {
                    if (existing.isEmpty()) return
                    val updated: String
                    if (selEnd > selStart) {
                        updated = existing.removeRange(selStart, selEnd)
                    } else if (selStart < existing.length) {
                        updated = existing.removeRange(selStart, selStart + 1)
                    } else {
                        return
                    }
                    if (setNodeTextAndCursor(node, updated, selStart)) {
                        pushUndoSnapshot(node, existing, selStart)
                    }
                }
                code == HID_HOME -> {
                    val lineStart = if (selStart > 0) {
                        existing.lastIndexOf('\n', selStart - 1).let { if (it >= 0) it + 1 else 0 }
                    } else {
                        0
                    }
                    if (hasShift) {
                        setNodeSelection(node, lineStart, selEnd)
                    } else {
                        setNodeSelection(node, lineStart, lineStart)
                    }
                }
                code == HID_LEFT -> {
                    if (existing.isNotEmpty() || selStart > 0) {
                        val next = when {
                            hasShift -> (selStart - 1).coerceAtLeast(0)
                            selEnd > selStart -> selStart
                            else -> (selStart - 1).coerceAtLeast(0)
                        }
                        setNodeSelection(node, next, if (hasShift) selEnd else next)
                    } else {
                        val args = Bundle().apply {
                            putInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_MOVEMENT_GRANULARITY_INT,
                                AccessibilityNodeInfo.MOVEMENT_GRANULARITY_CHARACTER,
                            )
                            putBoolean(AccessibilityNodeInfo.ACTION_ARGUMENT_EXTEND_SELECTION_BOOLEAN, hasShift)
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_PREVIOUS_AT_MOVEMENT_GRANULARITY, args)
                    }
                }
                code == HID_RIGHT -> {
                    if (existing.isNotEmpty()) {
                        val next = when {
                            hasShift -> (selEnd + 1).coerceAtMost(existing.length)
                            selEnd > selStart -> selEnd
                            else -> (selEnd + 1).coerceAtMost(existing.length)
                        }
                        setNodeSelection(node, if (hasShift) selStart else next, next)
                    } else {
                        val args = Bundle().apply {
                            putInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_MOVEMENT_GRANULARITY_INT,
                                AccessibilityNodeInfo.MOVEMENT_GRANULARITY_CHARACTER,
                            )
                            putBoolean(AccessibilityNodeInfo.ACTION_ARGUMENT_EXTEND_SELECTION_BOOLEAN, hasShift)
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_NEXT_AT_MOVEMENT_GRANULARITY, args)
                    }
                }
                code == HID_UP -> {
                    val curLineStart = if (selStart > 0) {
                        existing.lastIndexOf('\n', selStart - 1).let { if (it >= 0) it + 1 else 0 }
                    } else {
                        0
                    }
                    if (curLineStart > 0) {
                        val col = selStart - curLineStart
                        val prevLineEnd = curLineStart - 1
                        val prevLineStart = if (prevLineEnd > 0) {
                            existing.lastIndexOf('\n', prevLineEnd - 1).let { if (it >= 0) it + 1 else 0 }
                        } else {
                            0
                        }
                        val target = (prevLineStart + col).coerceAtMost(prevLineEnd)
                        setNodeSelection(node, target, if (hasShift) selEnd else target)
                    } else {
                        val args = Bundle().apply {
                            putInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_MOVEMENT_GRANULARITY_INT,
                                AccessibilityNodeInfo.MOVEMENT_GRANULARITY_LINE,
                            )
                            putBoolean(AccessibilityNodeInfo.ACTION_ARGUMENT_EXTEND_SELECTION_BOOLEAN, hasShift)
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_PREVIOUS_AT_MOVEMENT_GRANULARITY, args)
                    }
                }
                code == HID_DOWN -> {
                    val curLineStart = if (selStart > 0) {
                        existing.lastIndexOf('\n', selStart - 1).let { if (it >= 0) it + 1 else 0 }
                    } else {
                        0
                    }
                    val nextNl = existing.indexOf('\n', selEnd)
                    if (nextNl >= 0) {
                        val col = selEnd - curLineStart
                        val nextLineStart = nextNl + 1
                        val nextLineEnd = existing.indexOf('\n', nextLineStart).let {
                            if (it >= 0) it else existing.length
                        }
                        val target = (nextLineStart + col).coerceAtMost(nextLineEnd)
                        setNodeSelection(node, if (hasShift) selStart else target, target)
                    } else {
                        val args = Bundle().apply {
                            putInt(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_MOVEMENT_GRANULARITY_INT,
                                AccessibilityNodeInfo.MOVEMENT_GRANULARITY_LINE,
                            )
                            putBoolean(AccessibilityNodeInfo.ACTION_ARGUMENT_EXTEND_SELECTION_BOOLEAN, hasShift)
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_NEXT_AT_MOVEMENT_GRANULARITY, args)
                    }
                }
                code == HID_ENTER -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val acted = node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                        if (acted) return
                    }
                    injectTextIntoFocusedNode("\n")
                }
                hasCtrl && code == HID_X -> {
                    if (node.performAction(AccessibilityNodeInfo.ACTION_CUT)) {
                        pushUndoSnapshot(node, existing, selStart)
                    }
                }
                hasCtrl && code == HID_Z -> {
                    if (!node.isEditable || node.isPassword) {
                        undoStack.clear()
                        undoEditorKey = null
                    } else {
                        val key = editorIdentity(node)
                        if (undoEditorKey != key) {
                            undoStack.clear()
                            undoEditorKey = key
                        } else if (undoStack.isNotEmpty()) {
                            val (prevText, prevCursor) = undoStack.removeLast()
                            setNodeTextAndCursor(node, prevText, prevCursor)
                        }
                    }
                }
                hasCtrl && code == HID_V -> {
                    if (node.performAction(AccessibilityNodeInfo.ACTION_PASTE)) {
                        pushUndoSnapshot(node, existing, selStart)
                    }
                }
                hasCtrl && code == HID_C -> {
                    node.performAction(AccessibilityNodeInfo.ACTION_COPY)
                }
                hasCtrl && code == HID_A -> {
                    setNodeSelection(node, 0, existing.length)
                }
            }
        } finally {
            @Suppress("DEPRECATION")
            node.recycle()
        }
    }
}
