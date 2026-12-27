// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  defineComponent,
  h,
  markRaw,
  onActivated,
  onBeforeUnmount,
  onDeactivated,
  onMounted,
  ref,
  shallowRef,
  type Component,
  type ShallowRef,
} from 'vue'
import { useI18n } from 'vue-i18n'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import { scheduleAfterPaint } from '@/composables/useKeepAliveState'

export interface DesktopPageOptions {
  /** Component name matching `KEEP_ALIVE_INCLUDE` (or omitted for excluded routes like onboarding). */
  name: string
  /** Optional i18n key displayed inside the Frame-1 loading shell. */
  titleKey?: string
  /** Memoized lazy chunk loader (`routeLoaders.*`). */
  load: () => Promise<unknown>
}

let testDeferOverride: boolean | null = null

/**
 * Test-only hook allowing paint-ordering specs to exercise the production
 * post-paint deferral path deterministically under jsdom / Vitest.
 */
export function setDesktopPageDeferInTests(defer: boolean | null): void {
  testDeferOverride = defer
}

function shouldDeferBodyMount(): boolean {
  if (testDeferOverride !== null) return testDeferOverride
  return import.meta.env.MODE !== 'test'
}

function extractComponent(mod: unknown): Component {
  if (mod && typeof mod === 'object' && 'default' in mod) {
    return (mod as { default: Component }).default
  }
  return mod as Component
}

/**
 * Wraps a lazy Desktop view in a synchronous, named, lightweight route shell.
 *
 * Navigation contract ("switch first, load after paint"):
 * 1. Vue Router resolves the destination synchronously (0ms wait for lazy chunk
 *    import or heavy component setup), switching sidebar active state and
 *    replacing the previous view immediately with a lightweight spinner shell.
 * 2. After the shell has had a paint opportunity (`scheduleAfterPaint`), the
 *    memoized body chunk is imported and mounted — even if the chunk was
 *    already cached — so heavy setup/DOM creation never stalls the previous view.
 * 3. Once mounted, the cached `<KeepAlive>` wrapper retains its mounted body
 *    and never resets back to the loading shell on revisit.
 * 4. Each page owns its own scroll pane with passive scroll tracking and
 *    post-paint restore, avoiding shared `v-main` scrollTo layout thrash.
 */
export function defineDesktopPage(options: DesktopPageOptions): Component {
  return defineComponent({
    name: options.name,
    setup() {
      const { t } = useI18n()
      const paneEl = ref<HTMLElement | null>(null)
      const bodyComponent: ShallowRef<Component | null> = shallowRef(null)
      const loadError = ref<string | null>(null)

      let mounted = false
      let active = false
      let loadToken = 0
      let savedScrollTop = 0
      let cancelPostPaint: (() => void) | null = null
      let cancelScrollRestore: (() => void) | null = null

      function cancelScheduled() {
        if (cancelPostPaint) {
          cancelPostPaint()
          cancelPostPaint = null
        }
        if (cancelScrollRestore) {
          cancelScrollRestore()
          cancelScrollRestore = null
        }
      }

      async function runBodyLoad(token: number) {
        const alreadyLoaded = bodyComponent.value
        if (!mounted || !active || token !== loadToken || alreadyLoaded) return
        try {
          const mod = await options.load()
          if (!mounted || !active || token !== loadToken) return
          loadError.value = null
          bodyComponent.value = markRaw(extractComponent(mod))
        } catch (err) {
          if (!mounted || !active || token !== loadToken) return
          loadError.value = err instanceof Error ? err.message : String(err)
        }
      }

      function scheduleBodyLoad() {
        if (bodyComponent.value) return
        cancelScheduled()
        loadError.value = null
        const token = ++loadToken
        if (shouldDeferBodyMount()) {
          cancelPostPaint = scheduleAfterPaint(() => {
            cancelPostPaint = null
            void runBodyLoad(token)
          })
        } else {
          void runBodyLoad(token)
        }
      }

      function onPaneScroll(e: Event) {
        if (!active) return
        const target = e.target as HTMLElement | null
        if (target) savedScrollTop = target.scrollTop
      }

      onMounted(() => {
        mounted = true
        active = true
        paneEl.value?.addEventListener('scroll', onPaneScroll, { passive: true })
        scheduleBodyLoad()
      })

      onActivated(() => {
        active = true
        if (!bodyComponent.value) {
          scheduleBodyLoad()
          return
        }
        if (savedScrollTop > 0) {
          if (cancelScrollRestore) cancelScrollRestore()
          const targetTop = savedScrollTop
          cancelScrollRestore = scheduleAfterPaint(() => {
            cancelScrollRestore = null
            if (active && paneEl.value) {
              paneEl.value.scrollTop = targetTop
            }
          })
        }
      })

      onDeactivated(() => {
        active = false
        loadToken += 1
        cancelScheduled()
      })

      onBeforeUnmount(() => {
        mounted = false
        active = false
        loadToken += 1
        cancelScheduled()
        paneEl.value?.removeEventListener('scroll', onPaneScroll)
      })

      return () => {
        const Body = bodyComponent.value
        const title = options.titleKey ? t(options.titleKey) : ''
        return h(
          'div',
          {
            ref: paneEl,
            class: 'mh-desktop-page-pane',
          },
          Body
            ? [h(Body)]
            : [
                h(DesktopPageLoadingShell, {
                  title,
                  error: loadError.value,
                  onRetry: scheduleBodyLoad,
                }),
              ],
        )
      }
    },
  })
}
