package fans.itachi.meshharbor.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AnsiTerminalBufferTest {

    @Test
    fun parsesAnsiSgrColorsAndStripsOscTitles() {
        val buf = AnsiTerminalBuffer()
        buf.appendText("\u001B]0;user@host: ~\u0007\u001B[1;32muser@host\u001B[0m:~$ ls\r\nfile.txt")

        assertEquals("user@host:~$ ls\nfile.txt", buf.plainText())
        val annotated = buf.snapshotAnnotatedLines()
        assertEquals(2, annotated.size)
        assertEquals("user@host:~$ ls", annotated[0].text)
        assertTrue(annotated[0].spanStyles.isNotEmpty())
    }

    @Test
    fun handlesBackspaceCarriageReturnAndEraseLine() {
        val buf = AnsiTerminalBuffer()
        buf.appendText("hello world\rhi\u001B[K\nabcd\b\bXY")

        assertEquals("hi\nabXY", buf.plainText())
    }

    @Test
    fun boundsScrollbackToMaxLines() {
        val buf = AnsiTerminalBuffer(maxLines = 10)
        for (i in 1..25) {
            buf.appendText("line-$i\n")
        }
        val lines = buf.plainText().lines()
        assertTrue(lines.size <= 10)
        assertFalse(buf.plainText().contains("line-1\n"))
        assertTrue(buf.plainText().contains("line-25"))
    }
}
