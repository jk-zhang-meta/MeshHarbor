package fans.itachi.meshharbor.terminal

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight

/**
 * Lightweight VT100 / ANSI SGR terminal emulator for MeshHarbor's built-in passwordless SSH client.
 * Handles SGR 16-color/bold attributes, CR/LF/BS/TAB, CSI erase-line (`K`), erase-screen (`J`),
 * OSC window-title stripping, and bounded 2000-line scrollback.
 */
class AnsiTerminalBuffer(private val maxLines: Int = 2000) {

    data class StyledSegment(
        val text: String,
        val fg: Color,
        val bold: Boolean,
    )

    private data class Cell(
        val ch: Char,
        val fg: Color,
        val bold: Boolean,
    )

    companion object {
        val DEFAULT_FG = Color(0xFFE6EDF3)

        private val ANSI_STANDARD = arrayOf(
            Color(0xFF484F58), // 30 black
            Color(0xFFFF7B72), // 31 red
            Color(0xFF3FB950), // 32 green
            Color(0xFFD29922), // 33 yellow
            Color(0xFF58A6FF), // 34 blue
            Color(0xFFBC8CFF), // 35 magenta
            Color(0xFF39C5CF), // 36 cyan
            Color(0xFFB1BAC4), // 37 white
        )

        private val ANSI_BRIGHT = arrayOf(
            Color(0xFF6E7681), // 90 bright black
            Color(0xFFFFA198), // 91 bright red
            Color(0xFF56D364), // 92 bright green
            Color(0xFFE3B341), // 93 bright yellow
            Color(0xFF79C0FF), // 94 bright blue
            Color(0xFFD2A8FF), // 95 bright magenta
            Color(0xFF56D4DD), // 96 bright cyan
            Color(0xFFFFFFFF), // 97 bright white
        )
    }

    private enum class ParseState { NORMAL, ESC, CSI, OSC }

    private val lines = ArrayList<MutableList<Cell>>().apply { add(mutableListOf()) }
    private var cursorRow = 0
    private var cursorCol = 0

    private var currentFg = DEFAULT_FG
    private var currentBold = false

    private var parseState = ParseState.NORMAL
    private val escBuf = StringBuilder()

    @Synchronized
    fun append(bytes: ByteArray) {
        val text = String(bytes, Charsets.UTF_8)
        for (ch in text) {
            processChar(ch)
        }
    }

    @Synchronized
    fun appendText(text: String) {
        for (ch in text) {
            processChar(ch)
        }
    }

    @Synchronized
    fun clear() {
        lines.clear()
        lines.add(mutableListOf())
        cursorRow = 0
        cursorCol = 0
        currentFg = DEFAULT_FG
        currentBold = false
        parseState = ParseState.NORMAL
        escBuf.clear()
    }

    @Synchronized
    fun plainText(): String = buildString {
        lines.forEachIndexed { idx, row ->
            row.forEach { append(it.ch) }
            if (idx < lines.lastIndex) append('\n')
        }
    }

    @Synchronized
    fun snapshotAnnotatedLines(): List<AnnotatedString> {
        return lines.map { row ->
            if (row.isEmpty()) {
                AnnotatedString("")
            } else {
                buildAnnotatedString {
                    var i = 0
                    while (i < row.size) {
                        val fg = row[i].fg
                        val bold = row[i].bold
                        val start = i
                        while (i < row.size && row[i].fg == fg && row[i].bold == bold) {
                            i++
                        }
                        val chunk = CharArray(i - start) { row[start + it].ch }.concatToString()
                        pushStyle(
                            SpanStyle(
                                color = fg,
                                fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal,
                            ),
                        )
                        append(chunk)
                        pop()
                    }
                }
            }
        }
    }

    private fun processChar(ch: Char) {
        when (parseState) {
            ParseState.NORMAL -> when (ch) {
                '\u001B' -> {
                    parseState = ParseState.ESC
                    escBuf.clear()
                }
                '\r' -> cursorCol = 0
                '\n' -> newLine()
                '\b' -> {
                    if (cursorCol > 0) cursorCol--
                }
                '\t' -> {
                    val spaces = 4 - (cursorCol % 4)
                    repeat(spaces) { writePrintable(' ') }
                }
                '\u0007' -> Unit // BEL
                else -> if (ch >= ' ') writePrintable(ch)
            }
            ParseState.ESC -> when (ch) {
                '[' -> {
                    parseState = ParseState.CSI
                    escBuf.clear()
                }
                ']' -> {
                    parseState = ParseState.OSC
                    escBuf.clear()
                }
                else -> parseState = ParseState.NORMAL
            }
            ParseState.OSC -> {
                if (ch == '\u0007' || ch == '\\') {
                    parseState = ParseState.NORMAL
                }
            }
            ParseState.CSI -> {
                if (ch in '@'..'~') {
                    handleCsi(escBuf.toString(), ch)
                    parseState = ParseState.NORMAL
                } else if (escBuf.length < 64) {
                    escBuf.append(ch)
                } else {
                    parseState = ParseState.NORMAL
                }
            }
        }
    }

    private fun writePrintable(ch: Char) {
        val row = lines[cursorRow]
        while (row.size < cursorCol) {
            row.add(Cell(' ', DEFAULT_FG, false))
        }
        val cell = Cell(ch, currentFg, currentBold)
        if (cursorCol < row.size) {
            row[cursorCol] = cell
        } else {
            row.add(cell)
        }
        cursorCol++
    }

    private fun newLine() {
        cursorRow++
        cursorCol = 0
        if (cursorRow >= lines.size) {
            lines.add(mutableListOf())
        }
        if (lines.size > maxLines) {
            val drop = lines.size - maxLines
            repeat(drop) { lines.removeAt(0) }
            cursorRow = (cursorRow - drop).coerceAtLeast(0)
        }
    }

    private fun handleCsi(params: String, finalChar: Char) {
        val clean = params.removePrefix("?")
        val nums = if (clean.isEmpty()) emptyList() else clean.split(';').map { it.toIntOrNull() ?: 0 }
        when (finalChar) {
            'm' -> handleSgr(if (nums.isEmpty()) listOf(0) else nums)
            'K' -> {
                val mode = nums.firstOrNull() ?: 0
                val row = lines[cursorRow]
                when (mode) {
                    0 -> if (cursorCol < row.size) row.subList(cursorCol, row.size).clear()
                    1 -> for (i in 0 until cursorCol.coerceAtMost(row.size)) row[i] = Cell(' ', DEFAULT_FG, false)
                    2 -> row.clear()
                }
            }
            'J' -> {
                val mode = nums.firstOrNull() ?: 0
                if (mode == 2 || mode == 3) {
                    lines.clear()
                    lines.add(mutableListOf())
                    cursorRow = 0
                    cursorCol = 0
                }
            }
            'C' -> cursorCol += (nums.firstOrNull() ?: 1).coerceAtLeast(1)
            'D' -> cursorCol = (cursorCol - (nums.firstOrNull() ?: 1).coerceAtLeast(1)).coerceAtLeast(0)
            'G' -> cursorCol = ((nums.firstOrNull() ?: 1) - 1).coerceAtLeast(0)
            'H', 'f' -> {
                if (nums.isEmpty() || (nums.getOrElse(0) { 1 } == 1 && nums.getOrElse(1) { 1 } == 1)) {
                    cursorCol = 0
                }
            }
        }
    }

    private fun handleSgr(codes: List<Int>) {
        var i = 0
        while (i < codes.size) {
            when (val c = codes[i]) {
                0 -> {
                    currentFg = DEFAULT_FG
                    currentBold = false
                }
                1 -> currentBold = true
                22 -> currentBold = false
                in 30..37 -> currentFg = ANSI_STANDARD[c - 30]
                39 -> currentFg = DEFAULT_FG
                in 90..97 -> currentFg = ANSI_BRIGHT[c - 90]
                38 -> {
                    // Skip 256-color (38;5;n) or truecolor (38;2;r;g;b) gracefully
                    val mode = codes.getOrNull(i + 1)
                    if (mode == 5) {
                        i += 2
                    } else if (mode == 2 && i + 4 < codes.size) {
                        currentFg = Color(
                            red = codes[i + 2].coerceIn(0, 255),
                            green = codes[i + 3].coerceIn(0, 255),
                            blue = codes[i + 4].coerceIn(0, 255),
                        )
                        i += 4
                    }
                }
            }
            i++
        }
    }
}
