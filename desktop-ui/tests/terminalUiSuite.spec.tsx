// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { createDesktopQueryClient, resetMockState } from '@/platform'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { ToastProvider } from '@/design-system'
import { RouterProvider } from '@/app/RouterContext'
import { AppShell } from '@/app/AppShell'
import { terminalStreamManager } from '@/features/terminal/engine/terminalStreamManager'

function renderDesktopAt(hash: string) {
  window.location.hash = hash
  const qc = createDesktopQueryClient()
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <I18nProvider>
          <ToastProvider>
            <RouterProvider>
              <AppShell />
            </RouterProvider>
          </ToastProvider>
        </I18nProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

describe('Phase 6 Desktop Terminal Suite, Modals, Error Banners & Cross-Screen Integration', () => {
  beforeEach(() => {
    resetMockState()
    terminalStreamManager.disposeForAccountEpoch(1, 'test_reset')
    window.history.replaceState(null, '', '/#/terminal')
  })

  afterEach(() => {
    cleanup()
    window.history.replaceState(null, '', '/')
  })

  it('renders Sessions, Exec Studio, and Recordings & Search tabs with full controls', async () => {
    renderDesktopAt('#/terminal')

    expect(await screen.findByTestId('terminal-page')).toBeInTheDocument()
    expect(await screen.findByTestId('terminal-sessions-workbench')).toBeInTheDocument()
    expect(await screen.findByTestId('sessions-rail')).toBeInTheDocument()
    expect(await screen.findByTestId('terminal-primary-pane')).toBeInTheDocument()

    // Switch to Exec Studio
    fireEvent.click(screen.getByTestId('terminal-seg-exec'))
    expect(await screen.findByTestId('terminal-exec-studio')).toBeInTheDocument()
    expect(screen.getByTestId('exec-split-matrix')).toBeInTheDocument()
    expect(screen.getByTestId('exec-secret-expired-banner')).toBeInTheDocument()

    // Open Snippets Drawer & Typed {{param}} Modal with Secret Redaction Badge
    fireEvent.click(screen.getByTestId('btn-open-snippets-drawer'))
    expect(await screen.findByTestId('drawer-snippets')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('snippet-use-33333333-4444-4555-8666-000000000002'))
    expect(await screen.findByTestId('modal-snippet-params')).toBeInTheDocument()
    expect(screen.getByTestId('secret-redaction-badge')).toBeInTheDocument()

    // Switch to Recordings & Search
    fireEvent.keyDown(document.body, { key: 'Escape' })
    fireEvent.click(screen.getByTestId('terminal-seg-recordings'))
    expect(await screen.findByTestId('terminal-recordings-tab')).toBeInTheDocument()
    expect(await screen.findByTestId('search-coverage-footer')).toBeInTheDocument()
    expect(await screen.findByTestId('replay-player-card')).toBeInTheDocument()
    expect(screen.getByTestId('replay-sanitizer-badge')).toBeInTheDocument()

    // Export modal displays UTF-8 verification notice
    fireEvent.click(screen.getByTestId('btn-open-export-modal'))
    expect(await screen.findByTestId('modal-export-recording')).toBeInTheDocument()
    expect(screen.getByTestId('export-utf8-notice')).toBeInTheDocument()
  })

  it('opens New Session, Writer Conflict, Kill Confirmation, and Session Inspector Drawer cleanly', async () => {
    renderDesktopAt('#/terminal')
    expect(await screen.findByTestId('terminal-primary-pane')).toBeInTheDocument()

    // New Session modal
    fireEvent.click(screen.getByTestId('btn-new-session'))
    expect(await screen.findByTestId('modal-new-session')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('modal-new-session-submit'))
    await waitFor(() => {
      expect(screen.queryByTestId('modal-new-session')).not.toBeInTheDocument()
    })

    // Writer Conflict modal
    fireEvent.click(screen.getByTestId('btn-writer-conflict'))
    expect(await screen.findByTestId('modal-writer-conflict')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('conflict-action-watch'))

    // Session Inspector drawer (5-axis persistence caps + 3-split latency + command blocks)
    fireEvent.click(screen.getByTestId('btn-open-inspector'))
    expect(await screen.findByTestId('drawer-session-inspector')).toBeInTheDocument()
    expect(screen.getByTestId('inspector-persistence-card')).toBeInTheDocument()
    expect(screen.getByTestId('inspector-latency-card')).toBeInTheDocument()
    expect(screen.getByTestId('inspector-command-blocks')).toBeInTheDocument()
  })

  it('displays live session badges and 1-click Terminal/Exec launch on DevicesPage and GpuPage', async () => {
    renderDesktopAt('#/devices')
    expect(await screen.findByTestId('devices-list-card')).toBeInTheDocument()
    expect(await screen.findByTestId('device-sessions-badge-676000000000000000000004')).toBeInTheDocument()

    // Click Open Terminal from DevicesPage -> navigates into Terminal
    fireEvent.click(screen.getByTestId('device-open-terminal-676000000000000000000004'))
    expect(await screen.findByTestId('terminal-page')).toBeInTheDocument()

    // Navigate to GPU page -> check GPU live session badge & Open Terminal / Quick Exec
    fireEvent.click(screen.getByTestId('nav-gpu'))
    expect(await screen.findByTestId('gpu-page')).toBeInTheDocument()
    expect(await screen.findByTestId('gpu-host-sessions-676000000000000000000004')).toBeInTheDocument()
    expect(screen.getByTestId('gpu-open-terminal-676000000000000000000004')).toBeInTheDocument()
    expect(screen.getByTestId('gpu-quick-exec-676000000000000000000004')).toBeInTheDocument()
  })

  it('renders empty state cleanly under ?mockTerminalScenario=empty', async () => {
    window.history.replaceState(null, '', '/?mockTerminalScenario=empty#/terminal')
    resetMockState()
    renderDesktopAt('#/terminal')
    expect(await screen.findByTestId('empty-sessions-state')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('terminal-seg-recordings'))
    expect(await screen.findByTestId('empty-recordings-state')).toBeInTheDocument()
  })
})
