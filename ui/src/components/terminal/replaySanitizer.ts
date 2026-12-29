// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Restricted Replay & Read-Only Observer Escape Sequence Sanitizer (Web Dashboard).
 *
 * Strips OSC 52, OSC 4/10/11/12, OSC 0/1/2, DA1/DA2/DA3, DSR/CPR, XTVERSION,
 * DECRQM, window manipulation `CSI ... t`, BEL, Kitty graphics, Sixel, and
 * oversized DCS/APC/PM/SOS payloads (> 4 KiB).
 */

const MAX_STRING_SEQUENCE_BYTES = 4096
const OSC_BLOCK_RE = /\x1b\]([^\x07\x1b]*)(?:\x07|\x1b\\)/g
const CSI_BLOCK_RE = /\x1b\[([?>=!]?)([0-9;]*)([ $'"*+]?)([@-~])/g
const DCS_APC_PM_SOS_RE = /\x1b([P_^X])([\s\S]*?)(?:\x1b\\|$)/g

export interface SanitizeReplayOutput {
  sanitized: string
  strippedCount: number
  strippedKinds: string[]
}

export function sanitizeReplayOutput(raw: string): SanitizeReplayOutput {
  if (!raw) return { sanitized: '', strippedCount: 0, strippedKinds: [] }
  let strippedCount = 0
  const kinds = new Set<string>()

  let out = raw.replace(DCS_APC_PM_SOS_RE, (full, intro: string, body: string) => {
    if (intro === '_' && body.startsWith('G')) {
      strippedCount += 1
      kinds.add('kitty_graphics')
      return ''
    }
    if (intro === 'P' && /^[0-9;]*q/.test(body)) {
      strippedCount += 1
      kinds.add('sixel_graphics')
      return ''
    }
    if (intro === 'P' && (body.startsWith('$q') || body.startsWith('+q'))) {
      strippedCount += 1
      kinds.add('dcs_query')
      return ''
    }
    if (body.length > MAX_STRING_SEQUENCE_BYTES) {
      strippedCount += 1
      kinds.add('oversized_graphics')
      return ''
    }
    return full
  })

  out = out.replace(OSC_BLOCK_RE, (_full, content: string) => {
    const semi = content.indexOf(';')
    const code = (semi >= 0 ? content.slice(0, semi) : content).trim()
    if (code === '52') {
      strippedCount += 1
      kinds.add('osc_52')
      return ''
    }
    if (code === '4' || code === '10' || code === '11' || code === '12') {
      strippedCount += 1
      kinds.add(`osc_${code}`)
      return ''
    }
    if (content.length > MAX_STRING_SEQUENCE_BYTES) {
      strippedCount += 1
      kinds.add('oversized_osc')
      return ''
    }
    if (code === '133') {
      return `\x1b]${content}\x1b\\`
    }
    if (code === '0' || code === '1' || code === '2') {
      strippedCount += 1
      kinds.add('osc_title')
      return ''
    }
    return `\x1b]${content}\x1b\\`
  })

  out = out.replace(
    CSI_BLOCK_RE,
    (full, prefix: string, _params: string, intermediate: string, finalChar: string) => {
      if (finalChar === 'c' && (prefix === '' || prefix === '>' || prefix === '=')) {
        strippedCount += 1
        kinds.add('csi_da')
        return ''
      }
      if (finalChar === 'n' && (prefix === '' || prefix === '?')) {
        strippedCount += 1
        kinds.add('csi_dsr')
        return ''
      }
      if (finalChar === 't' && prefix === '' && intermediate === '') {
        strippedCount += 1
        kinds.add('csi_window')
        return ''
      }
      if (finalChar === 'q' && prefix === '>') {
        strippedCount += 1
        kinds.add('csi_xtversion')
        return ''
      }
      if (finalChar === 'p' && intermediate === '$') {
        strippedCount += 1
        kinds.add('csi_decrqm')
        return ''
      }
      return full
    },
  )

  if (out.includes('\x07')) {
    const before = out.length
    out = out.replace(/\x07/g, '')
    const removed = before - out.length
    if (removed > 0) {
      strippedCount += removed
      kinds.add('bel')
    }
  }

  return { sanitized: out, strippedCount, strippedKinds: Array.from(kinds) }
}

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
