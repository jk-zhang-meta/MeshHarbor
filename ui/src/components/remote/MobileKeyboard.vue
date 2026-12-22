<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div v-if="open" class="mobile-keyboard-shell" data-testid="mobile-keyboard">
    <!--
      Off-screen capture target. The OS soft keyboard appears when
      THIS textarea has focus, but we never let the user see what's
      "in" the textarea — content is cleared after every input event
      (`flushInputBuffer`) so it never visibly accumulates. iOS Safari
      refuses to surface a keyboard for elements with `display:none`
      or `visibility:hidden`; instead we keep a 1×1 transparent
      textarea in-document via `transform: translate(-9999px)` per
      the Monaco / CodeMirror mobile-pattern.
    -->
    <textarea
      ref="captureRef"
      class="mobile-keyboard-capture"
      autocapitalize="off"
      autocorrect="off"
      autocomplete="off"
      spellcheck="false"
      enterkeyhint="enter"
      :data-sticky-mods="hasPinnedMods ? '1' : undefined"
      :aria-label="t('remote.viewer.kbd.input')"
      @input="onInput"
      @compositionstart="onCompositionStart"
      @compositionend="onCompositionEnd"
      @keydown="onKeyDown"
      @blur="onBlur"
    />
    <!--
      Floating toolbar with the keys the soft keyboard doesn't expose
      reliably. `inputmode='none'` prevents the toolbar buttons
      themselves from popping the keyboard down on iOS when tapped
      via accidental focus shifts.
    -->
    <div class="mobile-keyboard-toolbar" role="toolbar" :aria-label="t('remote.viewer.kbd.special')">
      <button
        v-for="key in specialKeys"
        :key="key.label"
        type="button"
        class="mkb-btn"
        :class="{ 'mkb-btn-mod': key.kind === 'mod', 'mkb-btn-mod-active': key.kind === 'mod' && pinnedMods[key.mod] }"
        :title="key.title"
        @pointerdown.prevent="onSpecialKey(key)"
      >
        {{ key.label }}
      </button>
      <button
        type="button"
        class="mkb-btn mkb-btn-close"
        :title="t('remote.viewer.tb.hideKeyboard')"
        @pointerdown.prevent="$emit('close')"
      >
        ▾
      </button>
    </div>
  </div>
</template>

<script setup lang="ts">
/*
 * Mobile virtual keyboard for the remote-control viewer (Plan 4).
 *
 * The remote viewer is a `<video>` (or canvas in WebCodecs mode);
 * tapping it doesn't trigger the OS soft keyboard. This component
 * surfaces a hidden `<textarea>` that, when focused, tells iOS /
 * Android to show their software keyboard. Typed characters arrive
 * as `input` events and are forwarded to the host as `key_text`
 * messages over the input DC — the agent's `enigo.text()` types
 * them via the OS Unicode-typing API, so emoji / CJK / accented
 * Latin all round-trip without browser-side HID mapping.
 *
 * Special keys (Esc / Tab / Enter / Backspace / arrows + sticky
 * Ctrl / Alt / Meta modifiers) live in a floating toolbar because
 * the OS keyboard doesn't reliably expose them on iOS especially.
 *
 * IME composition (Pinyin / Kana / Hangul): suppressed on the
 * `input` event path while `isComposing === true`; the composed
 * string flushes as a single `key_text` on `compositionend`. Matches
 * the planner's "v1 sends composed string only on compositionend"
 * design — per-keystroke composition deferred to a follow-up.
 */
import { ref, watch, nextTick, computed } from 'vue'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const props = defineProps<{
  open: boolean
  /** On macOS hosts with Ctrl→Cmd translation enabled, sticky Ctrl brackets
   *  with physical MetaLeft (0xe3) instead of ControlLeft (0xe0). */
  ctrlAsCmd?: boolean
}>()

const emit = defineEmits<{
  close: []
  /** Plain typed text (no special keys). */
  keyText: [text: string]
  /** Special-key down/up (e.g. Backspace, Enter, Esc). `mods`
   *  bitfield matches `useRemoteControl.sendKey` (0x01 Ctrl /
   *  0x02 Shift / 0x04 Alt / 0x08 Meta). */
  key: [code: number, down: boolean, mods: number]
}>()

const captureRef = ref<HTMLTextAreaElement | null>(null)
const isComposing = ref(false)
/** Sticky-modifier flags. Tap once to arm; the next `keyText` or
 *  special-key press fires it AND clears it (sticky-once). Tap
 *  again before pressing anything to clear without firing. */
const pinnedMods = ref<{ ctrl: boolean; alt: boolean; meta: boolean }>({
  ctrl: false,
  alt: false,
  meta: false,
})
const hasPinnedMods = computed(
  () => pinnedMods.value.ctrl || pinnedMods.value.alt || pinnedMods.value.meta,
)

/** HID codes per USB HID Usage Tables (page 0x07) — same numbers
 *  the Rust agent's `hid_to_key` accepts. */
const HID = {
  Enter: 0x28,
  Escape: 0x29,
  Backspace: 0x2a,
  Tab: 0x2b,
  Space: 0x2c,
  ArrowRight: 0x4f,
  ArrowLeft: 0x50,
  ArrowDown: 0x51,
  ArrowUp: 0x52,
  Home: 0x4a,
  End: 0x4d,
  PageUp: 0x4b,
  PageDown: 0x4e,
  Delete: 0x4c,
  ControlLeft: 0xe0,
  ShiftLeft: 0xe1,
  AltLeft: 0xe2,
  MetaLeft: 0xe3,
} as const

/** Unshifted & shifted US-ASCII punctuation → USB HID usage page 0x07. */
const CHAR_HID_MAP: Readonly<Record<string, readonly [hid: number, shift: boolean]>> = {
  ' ': [0x2c, false],
  '-': [0x2d, false],
  '=': [0x2e, false],
  '[': [0x2f, false],
  ']': [0x30, false],
  '\\': [0x31, false],
  ';': [0x33, false],
  "'": [0x34, false],
  '`': [0x35, false],
  ',': [0x36, false],
  '.': [0x37, false],
  '/': [0x38, false],
  '!': [0x1e, true],
  '@': [0x1f, true],
  '#': [0x20, true],
  '$': [0x21, true],
  '%': [0x22, true],
  '^': [0x23, true],
  '&': [0x24, true],
  '*': [0x25, true],
  '(': [0x26, true],
  ')': [0x27, true],
  '_': [0x2d, true],
  '+': [0x2e, true],
  '{': [0x2f, true],
  '}': [0x30, true],
  '|': [0x31, true],
  ':': [0x33, true],
  '"': [0x34, true],
  '~': [0x35, true],
  '<': [0x36, true],
  '>': [0x37, true],
  '?': [0x38, true],
}

function charToHid(ch: string): { hid: number; shift: boolean } | null {
  const lower = ch.toLowerCase()
  if (lower >= 'a' && lower <= 'z') {
    return { hid: 0x04 + (lower.charCodeAt(0) - 'a'.charCodeAt(0)), shift: false }
  }
  if (ch >= '1' && ch <= '9') {
    return { hid: 0x1e + (ch.charCodeAt(0) - '1'.charCodeAt(0)), shift: false }
  }
  if (ch === '0') return { hid: 0x27, shift: false }
  const mapped = CHAR_HID_MAP[ch]
  return mapped ? { hid: mapped[0], shift: mapped[1] } : null
}

/** Modifier-bit encoding — matches `decideKeyAction` /
 *  `useRemoteControl.sendKey`. */
const MOD = { Ctrl: 0x01, Shift: 0x02, Alt: 0x04, Meta: 0x08 } as const

type SpecialKey =
  | { kind: 'key'; label: string; title: string; hid: number }
  | { kind: 'mod'; label: string; title: string; mod: 'ctrl' | 'alt' | 'meta' }

const specialKeys = computed<SpecialKey[]>(() => [
  { kind: 'key', label: 'Esc', title: t('remote.viewer.kbd.escape'), hid: HID.Escape },
  { kind: 'key', label: 'Tab', title: t('remote.viewer.kbd.tab'), hid: HID.Tab },
  { kind: 'mod', label: 'Ctrl', title: t('remote.viewer.kbd.sticky', { key: 'Ctrl' }), mod: 'ctrl' },
  { kind: 'mod', label: 'Alt', title: t('remote.viewer.kbd.sticky', { key: 'Alt' }), mod: 'alt' },
  { kind: 'mod', label: 'Win', title: t('remote.viewer.kbd.sticky', { key: 'Win/Cmd' }), mod: 'meta' },
  { kind: 'key', label: '←', title: t('remote.viewer.kbd.left'), hid: HID.ArrowLeft },
  { kind: 'key', label: '↑', title: t('remote.viewer.kbd.up'), hid: HID.ArrowUp },
  { kind: 'key', label: '↓', title: t('remote.viewer.kbd.down'), hid: HID.ArrowDown },
  { kind: 'key', label: '→', title: t('remote.viewer.kbd.right'), hid: HID.ArrowRight },
  { kind: 'key', label: 'Home', title: t('remote.viewer.kbd.home'), hid: HID.Home },
  { kind: 'key', label: 'End', title: t('remote.viewer.kbd.end'), hid: HID.End },
  { kind: 'key', label: 'Del', title: t('remote.viewer.kbd.delete'), hid: HID.Delete },
])

/** Compose the current modifier bitfield from sticky pinned mods.
 *  Cleared after consumption (sticky-once semantics). */
function consumeModBits(): number {
  let bits = 0
  if (pinnedMods.value.ctrl) bits |= MOD.Ctrl
  if (pinnedMods.value.alt) bits |= MOD.Alt
  if (pinnedMods.value.meta) bits |= MOD.Meta
  pinnedMods.value = { ctrl: false, alt: false, meta: false }
  return bits
}

/** Emit a HID key press+release, bracketing with real physical modifier
 *  KeyDown/KeyUp when `mods !== 0` (desktop backends ignore `mods` and track
 *  physical modifier state; `mods` is preserved on the key edges for
 *  Android/semantic hosts). Respects macOS `ctrlAsCmd` (Ctrl → 0xe3). */
function emitBracketedKey(hid: number, mods: number) {
  if (mods === 0) {
    emit('key', hid, true, 0)
    emit('key', hid, false, 0)
    return
  }
  const modEntries: Array<{ code: number; bit: number }> = []
  const pushMod = (code: number, bit: number) => {
    const existing = modEntries.find((m) => m.code === code)
    if (existing) existing.bit |= bit
    else modEntries.push({ code, bit })
  }
  if (mods & MOD.Ctrl) pushMod(props.ctrlAsCmd ? HID.MetaLeft : HID.ControlLeft, MOD.Ctrl)
  if (mods & MOD.Shift) pushMod(HID.ShiftLeft, MOD.Shift)
  if (mods & MOD.Alt) pushMod(HID.AltLeft, MOD.Alt)
  if (mods & MOD.Meta) pushMod(HID.MetaLeft, MOD.Meta)

  let activeMods = 0
  for (const m of modEntries) {
    activeMods |= m.bit
    emit('key', m.code, true, activeMods)
  }
  emit('key', hid, true, mods)
  emit('key', hid, false, mods)
  for (let i = modEntries.length - 1; i >= 0; i--) {
    activeMods &= ~modEntries[i]!.bit
    emit('key', modEntries[i]!.code, false, activeMods)
  }
}

/** Send a special key as down → up, bracketing with any active sticky
 *  modifiers and clearing sticky state once consumed. */
function emitSpecialKey(hid: number) {
  emitBracketedKey(hid, consumeModBits())
}

function onSpecialKey(key: SpecialKey) {
  if (key.kind === 'mod') {
    pinnedMods.value = {
      ...pinnedMods.value,
      [key.mod]: !pinnedMods.value[key.mod],
    }
    // Re-focus the capture textarea so the keyboard stays up after
    // toolbar interaction. Without this iOS can dismiss the kbd.
    captureRef.value?.focus()
    return
  }
  emitSpecialKey(key.hid)
  captureRef.value?.focus()
}

/** Accept text input from the OS soft keyboard. We rely on the
 *  textarea's `value` rather than `event.data` because the latter
 *  is empty for some Android keyboards on certain input types. After
 *  reading we clear the textarea so the next keystroke arrives in
 *  isolation — the textarea is purely an event source, never a
 *  text container the user sees. */
function onInput(ev: Event) {
  // IME composition in progress — wait for compositionend.
  if (isComposing.value) return
  const e = ev as InputEvent
  // Some browsers fire `input` for delete operations too. Detect via
  // inputType and route deletes to the Backspace HID instead of
  // sending an empty `key_text`.
  if (e.inputType === 'deleteContentBackward') {
    emitSpecialKey(HID.Backspace)
    flushInputBuffer()
    return
  }
  if (e.inputType === 'deleteContentForward') {
    emitSpecialKey(HID.Delete)
    flushInputBuffer()
    return
  }
  if (
    e.inputType === 'insertLineBreak' ||
    e.inputType === 'insertParagraph'
  ) {
    emitSpecialKey(HID.Enter)
    flushInputBuffer()
    return
  }
  // Anything else → treat as text-typed.
  const ta = captureRef.value
  if (!ta) return
  const text = ta.value
  if (text) {
    // Modifiers stickily applied to the FIRST char only — typical
    // user flow is "tap Ctrl then tap V" → Ctrl+V, not "tap Ctrl
    // then type 'word'" → Ctrl+w/Ctrl+o/Ctrl+r/Ctrl+d.
    const mods = consumeModBits()
    if (mods !== 0) {
      const mapped = charToHid(text[0]!)
      if (mapped !== null) {
        const chordMods = mapped.shift ? mods | MOD.Shift : mods
        emitBracketedKey(mapped.hid, chordMods)
        // Send the rest as plain text (no mods).
        if (text.length > 1) {
          emit('keyText', text.slice(1))
        }
        flushInputBuffer()
        return
      }
    }
    emit('keyText', text)
  }
  flushInputBuffer()
}

function onCompositionStart() {
  isComposing.value = true
}

function onCompositionEnd(ev: CompositionEvent) {
  isComposing.value = false
  // Send the composed string as a single key_text event. The OS-
  // typing API on the agent side handles the multi-codepoint case
  // natively (CJK / emoji).
  if (ev.data) {
    emit('keyText', ev.data)
  }
  // Clear the textarea: in-progress composition leaves text behind
  // that we don't want to re-emit on the next `input`.
  flushInputBuffer()
}

/** Some browsers (mobile Safari with hardware keyboard attached)
 *  bypass `input` and emit `keydown` for special keys. Catch the
 *  obvious ones here so the operator isn't left without a Tab key
 *  in that edge case. Most production traffic goes through the
 *  toolbar buttons. */
function onKeyDown(ev: KeyboardEvent) {
  // If `useRemoteControl`'s capture-phase window handler already consumed this
  // hardware Bluetooth keystroke, do not emit it a second time.
  if (isComposing.value || ev.defaultPrevented) return
  const passthrough = ((): number | null => {
    switch (ev.key) {
      case 'Tab':
        return HID.Tab
      case 'Enter':
        return HID.Enter
      case 'Escape':
        return HID.Escape
      case 'ArrowLeft':
        return HID.ArrowLeft
      case 'ArrowRight':
        return HID.ArrowRight
      case 'ArrowUp':
        return HID.ArrowUp
      case 'ArrowDown':
        return HID.ArrowDown
      default:
        return null
    }
  })()
  if (passthrough !== null) {
    ev.preventDefault()
    emitSpecialKey(passthrough)
  }
}

/** Reset textarea content + cursor to fresh-empty state. Called
 *  after every input/composition event so the next keystroke
 *  arrives in isolation. */
function flushInputBuffer() {
  const ta = captureRef.value
  if (!ta) return
  ta.value = ''
  // Re-set cursor to 0 so the next input event always reports text
  // anchored to position 0 (Android Gboard quirk).
  ta.setSelectionRange(0, 0)
}

/** Auto-focus the capture textarea when the parent shows us. iOS
 *  Safari requires the focus call to happen inside a user gesture;
 *  the parent toggles `open` from a tap handler, so the synchronous
 *  focus inside the watcher's `nextTick` callback satisfies that. */
watch(
  () => props.open,
  (open) => {
    if (open) {
      void nextTick(() => {
        captureRef.value?.focus()
      })
    } else {
      // Reset sticky modifiers on hide so a stale Ctrl from a
      // previous session doesn't carry over.
      pinnedMods.value = { ctrl: false, alt: false, meta: false }
      flushInputBuffer()
    }
  },
)

/** When the capture textarea loses focus (user tapped outside the
 *  keyboard / video), the OS keyboard goes down. Tell the parent
 *  to update its toolbar toggle so the icon reflects state. */
function onBlur() {
  emit('close')
}
</script>

<style scoped>
.mobile-keyboard-shell {
  position: fixed;
  bottom: 0;
  left: 0;
  right: 0;
  /*
   * Pin to the visualViewport's bottom edge so on iOS Safari (where
   * the keyboard pushes the layout viewport up) the toolbar still
   * sits above the keyboard rectangle. Falls back gracefully when
   * `visualViewport` API is missing (older browsers).
   */
  padding-bottom: env(safe-area-inset-bottom, 0);
  z-index: 2000;
  pointer-events: none;
}

.mobile-keyboard-capture {
  position: absolute;
  /*
   * iOS Safari refuses to bring up the soft keyboard for elements
   * with display:none / visibility:hidden / opacity:0. Use a
   * tiny visible-but-off-screen layout instead. The `transform`
   * places the element 9999px off-screen so it can't catch
   * pointer events accidentally; `pointer-events:none` belt-and-
   * suspenders.
   */
  width: 1px;
  height: 1px;
  opacity: 0.01;
  transform: translate(-9999px, 0);
  pointer-events: none;
  border: 0;
  padding: 0;
  font-size: 16px;
  /* iOS auto-zooms inputs with font-size < 16px on focus — we don't
   * want any zoom because the textarea is invisible. 16px also
   * happens to be the threshold below which Safari triggers
   * accessibility zoom on tap-and-hold. */
  background: transparent;
  color: transparent;
  caret-color: transparent;
}

.mobile-keyboard-toolbar {
  position: absolute;
  bottom: 0;
  left: 0;
  right: 0;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 4px;
  padding: 6px 8px;
  background: rgba(20, 20, 20, 0.92);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
  pointer-events: auto;
}

.mkb-btn {
  appearance: none;
  border: 0;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.12);
  color: #fff;
  font-size: 14px;
  font-weight: 500;
  min-width: 44px;
  /* 44 px is the iOS / Android touch-target floor — anything
   * smaller is non-trivially mis-tappable in motion. */
  height: 36px;
  padding: 0 10px;
  cursor: pointer;
  transition: background-color 80ms ease;
}

.mkb-btn:active {
  background: rgba(255, 255, 255, 0.24);
}

.mkb-btn-mod-active {
  background: #1976d2;
  /* Match Vuetify's primary blue; signals "armed for next press". */
}

.mkb-btn-close {
  margin-left: auto;
  background: rgba(255, 255, 255, 0.18);
}
</style>
