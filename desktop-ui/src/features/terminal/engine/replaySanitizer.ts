// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Restricted Replay & Read-Only Observer Terminal Output Sanitizer.
 *
 * Strips all side-effecting and query-generating escape sequences so replay
 * players and read-only observers NEVER emit terminal replies, mutate the
 * clipboard, manipulate host windows, ring the host bell, or decode oversized
 * graphics payloads:
 *  - OSC 52 (clipboard read/write)
 *  - OSC 4 / 10 / 11 / 12 (color palette & fg/bg/cursor queries/mutations)
 *  - DA1 / DA2 / DA3 (`CSI [>=?]? [0-9;]* c`)
 *  - DSR / CPR / DECXCPR (`CSI [?]? [0-9;]* n`)
 *  - XTVERSION (`CSI > [0-9;]* q`) and DECRQM (`CSI [?]? [0-9;]* $ p`)
 *  - Window manipulation (`CSI [0-9;]* t`)
 *  - Kitty graphics (`APC G ... ST`) and Sixel (`DCS ... q ... ST`)
 *  - Oversized DCS / APC / PM / SOS payloads (> 4 KiB)
 *  - Standalone BEL (`\x07`) outside safe OSC terminators
 */

const MAX_STRING_SEQUENCE_BYTES = 4096

export interface SanitizeReplayResult {
  sanitized: string
  strippedCount: number
  strippedKinds: string[]
}

const OSC_BLOCK_RE = /\x1b\]([^\x07\x1b]*)(?:\x07|\x1b\\)/g
const CSI_BLOCK_RE = /\x1b\[([?>=!]?)([0-9;]*)([ $'"*+]?)([@-~])/g
const DCS_APC_PM_SOS_RE = /\x1b([P_^X])([\s\S]*?)(?:\x1b\\|$)/g

function recordKind(kinds: Set<string>, kind: string): void {
  kinds.add(kind)
}

/**
 * Sanitize terminal output for restricted replay & observer rendering.
 * Preserves safe SGR styling, cursor moves, alt-screen, UTF-8/CJK/Emoji,
 * and OSC 133 semantic prompt markers.
 */
export function sanitizeReplayOutput(raw: string): SanitizeReplayResult {
  if (!raw) {
    return { sanitized: '', strippedCount: 0, strippedKinds: [] }
  }
  let strippedCount = 0
  const kinds = new Set<string>()

  // 1. Strip Kitty graphics, Sixel, DECRQSS/XTGETTCAP queries, and oversized DCS/APC/PM/SOS
  let out = raw.replace(DCS_APC_PM_SOS_RE, (full, intro: string, body: string) => {
    if (intro === '_' && body.startsWith('G')) {
      strippedCount += 1
      recordKind(kinds, 'kitty_graphics')
      return ''
    }
    if (intro === 'P' && /^[0-9;]*q/.test(body)) {
      strippedCount += 1
      recordKind(kinds, 'sixel_graphics')
      return ''
    }
    if (intro === 'P' && (body.startsWith('$q') || body.startsWith('+q'))) {
      strippedCount += 1
      recordKind(kinds, 'dcs_query')
      return ''
    }
    if (body.length > MAX_STRING_SEQUENCE_BYTES) {
      strippedCount += 1
      recordKind(kinds, 'oversized_graphics')
      return ''
    }
    return full
  })

  // 2. Strip side-effecting OSC sequences (OSC 52 clipboard, OSC 4/10/11/12 colors)
  //    while preserving safe OSC 133 prompt markers (converted to ST terminator so BEL check stays clean).
  out = out.replace(OSC_BLOCK_RE, (_full, content: string) => {
    const semi = content.indexOf(';')
    const code = (semi >= 0 ? content.slice(0, semi) : content).trim()
    if (code === '52') {
      strippedCount += 1
      recordKind(kinds, 'osc_52')
      return ''
    }
    if (code === '4' || code === '10' || code === '11' || code === '12') {
      strippedCount += 1
      recordKind(kinds, `osc_${code}`)
      return ''
    }
    if (content.length > MAX_STRING_SEQUENCE_BYTES) {
      strippedCount += 1
      recordKind(kinds, 'oversized_osc')
      return ''
    }
    if (code === '133') {
      // Preserve OSC 133 using ST terminator (no BEL emitted).
      return `\x1b]${content}\x1b\\`
    }
    // Strip OSC 0/1/2 window title mutations during replay so replay never renames host window.
    if (code === '0' || code === '1' || code === '2') {
      strippedCount += 1
      recordKind(kinds, 'osc_title')
      return ''
    }
    return `\x1b]${content}\x1b\\`
  })

  // 3. Strip DA1/DA2/DA3, DSR/CPR, XTVERSION, DECRQM, and window manipulation `CSI ... t`
  out = out.replace(
    CSI_BLOCK_RE,
    (full, prefix: string, _params: string, intermediate: string, finalChar: string) => {
      // Device Attributes (DA1/DA2/DA3): CSI c, CSI 0 c, CSI > c, CSI = c
      if (finalChar === 'c' && (prefix === '' || prefix === '>' || prefix === '=')) {
        strippedCount += 1
        recordKind(kinds, 'csi_da')
        return ''
      }
      // Device Status Report / Cursor Position Report (DSR/CPR): CSI 5 n, CSI 6 n, CSI ? 6 n
      if (finalChar === 'n' && (prefix === '' || prefix === '?')) {
        strippedCount += 1
        recordKind(kinds, 'csi_dsr')
        return ''
      }
      // Window manipulation: CSI ... t
      if (finalChar === 't' && prefix === '' && intermediate === '') {
        strippedCount += 1
        recordKind(kinds, 'csi_window')
        return ''
      }
      // XTVERSION: CSI > 0 q
      if (finalChar === 'q' && prefix === '>') {
        strippedCount += 1
        recordKind(kinds, 'csi_xtversion')
        return ''
      }
      // DECRQM mode query: CSI ... $ p
      if (finalChar === 'p' && intermediate === '$') {
        strippedCount += 1
        recordKind(kinds, 'csi_decrqm')
        return ''
      }
      return full
    },
  )

  // 4. Strip standalone BEL characters (`\x07`)
  if (out.includes('\x07')) {
    const before = out.length
    out = out.replace(/\x07/g, '')
    const removed = before - out.length
    if (removed > 0) {
      strippedCount += removed
      recordKind(kinds, 'bel')
    }
  }

  return {
    sanitized: out,
    strippedCount,
    strippedKinds: Array.from(kinds),
  }
}

/**
 * Convert ANSI/OSC terminal stream into readable plain text for the replay
 * plain-text log toggle and clipboard copy.
 */
export function stripAnsiToPlainText(raw: string): string {
  return raw
    .replace(OSC_BLOCK_RE, '')
    .replace(DCS_APC_PM_SOS_RE, '')
    .replace(CSI_BLOCK_RE, '')
    .replace(/\x1b[@-Z\\-_]/g, '')
    .replace(/\x07/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
}
