// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Stateful, Chunk-Boundary-Safe Restricted Replay & Read-Only Observer
 * Escape Sequence Sanitizer (Web Dashboard, Board C P2 #4).
 *
 * Holds incomplete ESC / CSI / OSC / DCS / APC / PM / SOS sequences AND split
 * UTF-16 surrogate pairs across streaming chunk boundaries (bounded to 4 KiB),
 * stripping OSC 52, OSC 4/10/11/12, OSC 0/1/2, DA1/DA2/DA3, DSR/CPR, XTVERSION,
 * DECRQM, window manipulation `CSI ... t`, BEL, Kitty graphics, Sixel, 8-bit C1
 * controls, and oversized DCS/APC/PM/SOS payloads (> 4 KiB).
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

type ParserState =
  | 'ground'
  | 'esc'
  | 'csi'
  | 'osc'
  | 'osc_esc'
  | 'str'
  | 'str_esc'
  | 'drop_str'
  | 'drop_str_esc'

export class IncrementalReplaySanitizer {
  private state: ParserState = 'ground'
  private buf = ''
  private strIntro = ''
  private pendingHighSurrogate = ''

  public reset(): void {
    this.state = 'ground'
    this.buf = ''
    this.strIntro = ''
    this.pendingHighSurrogate = ''
  }

  public push(chunk: string): SanitizeReplayOutput {
    if (!chunk) {
      return { sanitized: '', strippedCount: 0, strippedKinds: [] }
    }

    let input = this.pendingHighSurrogate + chunk
    this.pendingHighSurrogate = ''

    if (input.length > 0) {
      const lastCode = input.charCodeAt(input.length - 1)
      if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
        this.pendingHighSurrogate = input.slice(-1)
        input = input.slice(0, -1)
      }
    }

    let out = ''
    let strippedCount = 0
    const kinds = new Set<string>()
    const recordStrip = (kind: string) => {
      strippedCount += 1
      kinds.add(kind)
    }

    for (let i = 0; i < input.length; i += 1) {
      const ch = input[i]!
      const code = input.charCodeAt(i)

      switch (this.state) {
        case 'ground': {
          if (code === 0x1b) {
            this.state = 'esc'
            this.buf = '\x1b'
          } else if (code === 0x07) {
            recordStrip('bel')
          } else if (code === 0x9b) {
            this.state = 'csi'
            this.buf = '\x1b['
          } else if (code === 0x9d) {
            this.state = 'osc'
            this.buf = ''
          } else if (code === 0x90 || code === 0x98 || code === 0x9e || code === 0x9f) {
            this.state = 'str'
            this.strIntro = code === 0x90 ? 'P' : code === 0x9f ? '_' : code === 0x9e ? '^' : 'X'
            this.buf = ''
          } else if (code === 0x9c) {
            recordStrip('c1_st')
          } else {
            out += ch
          }
          break
        }

        case 'esc': {
          if (ch === '[') {
            this.state = 'csi'
            this.buf = '\x1b['
          } else if (ch === ']') {
            this.state = 'osc'
            this.buf = ''
          } else if (ch === 'P' || ch === '_' || ch === '^' || ch === 'X') {
            this.state = 'str'
            this.strIntro = ch
            this.buf = ''
          } else if (ch === 'Z') {
            recordStrip('esc_decid')
            this.buf = ''
            this.state = 'ground'
          } else if (code >= 0x20 && code <= 0x2f) {
            this.buf += ch
            if (this.buf.length > 4) {
              this.buf = ''
              this.state = 'ground'
              recordStrip('malformed_esc')
            }
          } else if (this.buf.length > 1 && code >= 0x30 && code <= 0x7e) {
            out += this.buf + ch
            this.buf = ''
            this.state = 'ground'
          } else {
            out += '\x1b' + ch
            this.buf = ''
            this.state = 'ground'
          }
          break
        }

        case 'csi': {
          this.buf += ch
          if (code >= 0x40 && code <= 0x7e) {
            const verdict = classifyCsiSequence(this.buf)
            if (verdict.allow) {
              out += this.buf
            } else {
              recordStrip(verdict.kind)
            }
            this.buf = ''
            this.state = 'ground'
          } else if (this.buf.length > MAX_STRING_SEQUENCE_BYTES) {
            recordStrip('oversized_csi')
            this.buf = ''
            this.state = 'ground'
          }
          break
        }

        case 'osc': {
          if (code === 0x07 || code === 0x9c) {
            const res = classifyOscPayload(this.buf)
            if (res.allow) {
              out += res.emit
            } else {
              recordStrip(res.kind)
            }
            this.buf = ''
            this.state = 'ground'
          } else if (code === 0x1b) {
            this.state = 'osc_esc'
          } else if (this.buf.length < MAX_STRING_SEQUENCE_BYTES) {
            this.buf += ch
          } else {
            recordStrip('oversized_osc')
            this.buf = ''
            this.state = 'drop_str'
          }
          break
        }

        case 'osc_esc': {
          if (ch === '\\') {
            const res = classifyOscPayload(this.buf)
            if (res.allow) {
              out += res.emit
            } else {
              recordStrip(res.kind)
            }
            this.buf = ''
            this.state = 'ground'
          } else {
            recordStrip('malformed_osc')
            this.buf = '\x1b'
            this.state = 'esc'
            i -= 1
          }
          break
        }

        case 'str': {
          if (code === 0x9c) {
            const res = classifyStringPayload(this.strIntro, this.buf)
            if (res.allow) {
              out += res.emit
            } else {
              recordStrip(res.kind)
            }
            this.buf = ''
            this.strIntro = ''
            this.state = 'ground'
          } else if (code === 0x1b) {
            this.state = 'str_esc'
          } else if (this.buf.length < MAX_STRING_SEQUENCE_BYTES) {
            this.buf += ch
          } else {
            recordStrip(classifyOversizedStringKind(this.strIntro, this.buf))
            this.buf = ''
            this.state = 'drop_str'
          }
          break
        }

        case 'str_esc': {
          if (ch === '\\') {
            const res = classifyStringPayload(this.strIntro, this.buf)
            if (res.allow) {
              out += res.emit
            } else {
              recordStrip(res.kind)
            }
            this.buf = ''
            this.strIntro = ''
            this.state = 'ground'
          } else if (this.buf.length + 2 <= MAX_STRING_SEQUENCE_BYTES) {
            this.buf += '\x1b' + ch
            this.state = 'str'
          } else {
            recordStrip(classifyOversizedStringKind(this.strIntro, this.buf))
            this.buf = ''
            this.state = 'drop_str'
          }
          break
        }

        case 'drop_str': {
          if (code === 0x07 || code === 0x9c) {
            this.state = 'ground'
            this.strIntro = ''
          } else if (code === 0x1b) {
            this.state = 'drop_str_esc'
          }
          break
        }

        case 'drop_str_esc': {
          if (ch === '\\') {
            this.state = 'ground'
            this.strIntro = ''
          } else if (code !== 0x1b) {
            this.state = 'drop_str'
          }
          break
        }
      }
    }

    return { sanitized: out, strippedCount, strippedKinds: Array.from(kinds) }
  }

  public flush(): SanitizeReplayOutput {
    let out = ''
    let strippedCount = 0
    const kinds = new Set<string>()
    if (this.pendingHighSurrogate) {
      out += '\uFFFD'
      this.pendingHighSurrogate = ''
    }
    if (this.state === 'str' || this.state === 'str_esc') {
      const res = classifyStringPayload(this.strIntro, this.buf)
      if (!res.allow) {
        strippedCount += 1
        kinds.add(res.kind)
      }
    } else if (this.state === 'osc' || this.state === 'osc_esc') {
      const res = classifyOscPayload(this.buf)
      if (!res.allow) {
        strippedCount += 1
        kinds.add(res.kind)
      }
    } else if (
      (this.state === 'csi' || this.state === 'esc' || this.state === 'drop_str' || this.state === 'drop_str_esc') &&
      this.buf.length > 0
    ) {
      strippedCount += 1
      kinds.add('truncated_escape')
    }
    this.reset()
    return { sanitized: out, strippedCount, strippedKinds: Array.from(kinds) }
  }
}

function classifyCsiSequence(seq: string): { allow: true } | { allow: false; kind: string } {
  const m = /^\x1b\[([?>=!]?)([0-9;]*)([ $'"*+]?)([@-~])$/.exec(seq)
  if (!m) return { allow: false, kind: 'csi_malformed' }
  const [, prefix = '', _params = '', intermediate = '', finalChar = ''] = m
  if (finalChar === 'c' && (prefix === '' || prefix === '>' || prefix === '=')) {
    return { allow: false, kind: 'csi_da' }
  }
  if (finalChar === 'n' && (prefix === '' || prefix === '?')) {
    return { allow: false, kind: 'csi_dsr' }
  }
  if (finalChar === 't' && prefix === '' && intermediate === '') {
    return { allow: false, kind: 'csi_window' }
  }
  if (finalChar === 'q' && prefix === '>') {
    return { allow: false, kind: 'csi_xtversion' }
  }
  if (finalChar === 'p' && intermediate === '$') {
    return { allow: false, kind: 'csi_decrqm' }
  }
  return { allow: true }
}

function classifyOscPayload(
  content: string,
): { allow: true; emit: string } | { allow: false; kind: string } {
  const semi = content.indexOf(';')
  const code = (semi >= 0 ? content.slice(0, semi) : content).trim()
  if (code === '52') return { allow: false, kind: 'osc_52' }
  if (code === '4' || code === '10' || code === '11' || code === '12') {
    return { allow: false, kind: `osc_${code}` }
  }
  if (code === '0' || code === '1' || code === '2') {
    return { allow: false, kind: 'osc_title' }
  }
  if (content.length > MAX_STRING_SEQUENCE_BYTES) {
    return { allow: false, kind: 'oversized_osc' }
  }
  return { allow: true, emit: `\x1b]${content}\x1b\\` }
}

function classifyOversizedStringKind(intro: string, body: string): string {
  if (intro === '_' && body.startsWith('G')) return 'kitty_graphics'
  if (intro === 'P' && /^[0-9;]*q/.test(body)) return 'sixel_graphics'
  return 'oversized_graphics'
}

function classifyStringPayload(
  intro: string,
  body: string,
): { allow: true; emit: string } | { allow: false; kind: string } {
  if (intro === '_' && body.startsWith('G')) return { allow: false, kind: 'kitty_graphics' }
  if (intro === 'P' && /^[0-9;]*q/.test(body)) return { allow: false, kind: 'sixel_graphics' }
  if (intro === 'P' && (body.startsWith('$q') || body.startsWith('+q'))) {
    return { allow: false, kind: 'dcs_query' }
  }
  if (body.length > MAX_STRING_SEQUENCE_BYTES) {
    return { allow: false, kind: 'oversized_graphics' }
  }
  return { allow: true, emit: `\x1b${intro}${body}\x1b\\` }
}

export function sanitizeReplayOutput(raw: string): SanitizeReplayOutput {
  if (!raw) return { sanitized: '', strippedCount: 0, strippedKinds: [] }
  const san = new IncrementalReplaySanitizer()
  const a = san.push(raw)
  const b = san.flush()
  return {
    sanitized: a.sanitized + b.sanitized,
    strippedCount: a.strippedCount + b.strippedCount,
    strippedKinds: Array.from(new Set([...a.strippedKinds, ...b.strippedKinds])),
  }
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
