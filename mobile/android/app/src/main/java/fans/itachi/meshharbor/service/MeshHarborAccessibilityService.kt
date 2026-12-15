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
        private const val HID_ENTER = 0x28
        private const val HID_ESC = 0x29
        private const val HID_BACKSPACE = 0x2A
        private const val HID_TAB = 0x2B
        private const val HID_HOME = 0x4A

        // Modifier bits matching ui/src/composables/touchControls.ts modsOf()
        private const val MOD_CTRL = 1
        private const val MOD_ALT = 4
        private const val MOD_META = 8
    }

    private val core get() = MeshHarborApplication.instance.core
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private sealed class ActionItem {
        data class Gesture(val description: GestureDescription) : ActionItem()
        data class GlobalNav(val action: Int) : ActionItem()
        data class TextInsert(val text: String) : ActionItem()
        data class SpecialKey(val code: Int, val mods: Int) : ActionItem()
    }

    private val actionQueue = Channel<ActionItem>(capacity = 128)

    private var lastNormX = 0.5f
    private var lastNormY = 0.5f

    private var leftButtonDown = false
    private var leftDownTimeMs = 0L
    private val leftDragPoints = mutableListOf<Pair<Float, Float>>()

    private val activeTouches = mutableMapOf<Int, MutableList<Pair<Float, Float>>>()

    override fun onServiceConnected() {
        super.onServiceConnected()
        core.setAccessibilityConnected(true)
        core.setRemoteInputListener(::handleRemoteInputJson)
        core.appendLog("INFO", TAG, "Accessibility service connected")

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
        core.setRemoteInputListener(null)
        core.setAccessibilityConnected(false)
        core.appendLog("INFO", TAG, "Accessibility service unbound")
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        core.setRemoteInputListener(null)
        core.setAccessibilityConnected(false)
        actionQueue.close()
        scope.cancel()
        super.onDestroy()
    }

    private fun handleRemoteInputJson(inputJson: String) {
        val host = core.remoteHostState.value
        if (!host.active || !host.allowInput) return

        scope.launch {
            try {
                val obj = JSONObject(inputJson)
                when (obj.optString("t")) {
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
                            actionQueue.trySend(ActionItem.TextInsert(text))
                        }
                    }
                }
            } catch (t: Throwable) {
                core.appendLog("WARN", TAG, "Failed to parse InputMsg: ${t.message}")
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
                    actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_BACK))
                }
            }
            "middle" -> {
                if (!down) {
                    actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_HOME))
                }
            }
        }
    }

    private fun onMouseRelease(btn: String) {
        if (btn == "left" && leftButtonDown) {
            leftButtonDown = false
            val heldMs = (System.currentTimeMillis() - leftDownTimeMs).coerceAtLeast(20L)
            if (leftDragPoints.isNotEmpty()) {
                dispatchPointerPath(leftDragPoints.toList(), heldMs)
            }
            leftDragPoints.clear()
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
        actionQueue.trySend(ActionItem.Gesture(desc))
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
        actionQueue.trySend(ActionItem.Gesture(desc))
    }

    private fun onKey(code: Int, down: Boolean, mods: Int) {
        if (!down) return
        when {
            code == HID_ESC -> actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_BACK))
            code == HID_HOME || ((mods and MOD_META) != 0 && code == HID_ENTER) ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_HOME))
            (mods and MOD_ALT) != 0 && code == HID_TAB ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_RECENTS))
            (mods and MOD_META) != 0 && code == HID_N ->
                actionQueue.trySend(ActionItem.GlobalNav(GLOBAL_ACTION_NOTIFICATIONS))
            else -> actionQueue.trySend(ActionItem.SpecialKey(code, mods))
        }
    }

    private suspend fun executeSerialized(item: ActionItem) {
        val host = core.remoteHostState.value
        if (!host.active || !host.allowInput) return

        when (item) {
            is ActionItem.GlobalNav -> {
                performGlobalAction(item.action)
            }
            is ActionItem.Gesture -> {
                val done = CompletableDeferred<Boolean>()
                val dispatched = dispatchGesture(
                    item.description,
                    object : GestureResultCallback() {
                        override fun onCompleted(gestureDescription: GestureDescription?) {
                            done.complete(true)
                        }

                        override fun onCancelled(gestureDescription: GestureDescription?) {
                            done.complete(false)
                        }
                    },
                    null,
                )
                if (dispatched) {
                    withTimeoutOrNull(GESTURE_TIMEOUT_MS) { done.await() }
                }
            }
            is ActionItem.TextInsert -> {
                injectTextIntoFocusedNode(item.text)
            }
            is ActionItem.SpecialKey -> {
                handleSpecialKeyOnFocusedNode(item.code, item.mods)
            }
        }
    }

    private fun findEditableFocus(): AccessibilityNodeInfo? {
        val focused = findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable) return focused
        return focused
    }

    private fun injectTextIntoFocusedNode(text: String) {
        val node = findEditableFocus() ?: return
        try {
            if (node.isEditable && node.actionList.any { it.id == AccessibilityNodeInfo.ACTION_SET_TEXT }) {
                val existing = node.text?.toString().orEmpty()
                val selStart = node.textSelectionStart.takeIf { it in 0..existing.length } ?: existing.length
                val selEnd = node.textSelectionEnd.takeIf { it in selStart..existing.length } ?: selStart
                val updated = existing.substring(0, selStart) + text + existing.substring(selEnd)
                val args = Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated)
                }
                if (node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                    val newCursor = (selStart + text.length).coerceAtMost(updated.length)
                    val selArgs = Bundle().apply {
                        putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, newCursor)
                        putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, newCursor)
                    }
                    node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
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
            when {
                code == HID_BACKSPACE -> {
                    val existing = node.text?.toString().orEmpty()
                    if (existing.isEmpty()) return
                    val selStart = node.textSelectionStart.takeIf { it in 0..existing.length } ?: existing.length
                    val selEnd = node.textSelectionEnd.takeIf { it in selStart..existing.length } ?: selStart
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
                    val args = Bundle().apply {
                        putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated)
                    }
                    if (node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                        val selArgs = Bundle().apply {
                            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, newCursor)
                            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, newCursor)
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
                    }
                }
                code == HID_ENTER -> {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val acted = node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                        if (acted) return
                    }
                    injectTextIntoFocusedNode("\n")
                }
                (mods and MOD_CTRL) != 0 && code == HID_V -> {
                    node.performAction(AccessibilityNodeInfo.ACTION_PASTE)
                }
                (mods and MOD_CTRL) != 0 && code == HID_C -> {
                    node.performAction(AccessibilityNodeInfo.ACTION_COPY)
                }
                (mods and MOD_CTRL) != 0 && code == HID_A -> {
                    val len = node.text?.length ?: 0
                    val selArgs = Bundle().apply {
                        putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
                        putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, len)
                    }
                    node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
                }
            }
        } finally {
            @Suppress("DEPRECATION")
            node.recycle()
        }
    }
}
