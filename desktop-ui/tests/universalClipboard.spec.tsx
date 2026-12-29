// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { resetMockState } from '@/platform/mockAdapter'
import ClipboardPage from '@/features/clipboard/ClipboardPage'

function renderClipboardPage(locale: 'en' | 'zh-CN' = 'en') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <I18nProvider initialLocale={locale}>
          <ToastProvider>
            <ClipboardPage />
          </ToastProvider>
        </I18nProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

describe('Universal Clipboard (MeshHarbor 9.1.0 Apple-Style)', () => {
  afterEach(() => {
    cleanup()
    resetMockState()
  })

  it('removes noisy excluded-apps / concealed guardrails and shows auto-fetch threshold', async () => {
    renderClipboardPage('en')

    await waitFor(() => {
      expect(screen.getByTestId('clipboard-item-cb-files-ready')).toBeInTheDocument()
    })

    // Zero annoying password-manager / concealed security guardrail controls in primary UI
    expect(screen.queryByTestId('clipboard-concealed-switch')).toBeNull()
    expect(screen.queryByTestId('clipboard-excluded-list')).toBeNull()

    // Auto-fetch selector present with 20 MiB default
    const select = screen.getByTestId('clipboard-autofetch-select') as HTMLSelectElement
    expect(select.value).toBe(String(20 * 1024 * 1024))
  })

  it('renders Text, Image thumbnail, P2P-ready multi-file, and On-Demand large file cards with kind filtering', async () => {
    renderClipboardPage('en')

    await waitFor(() => {
      expect(screen.getByTestId('clipboard-item-cb-files-ready')).toBeInTheDocument()
    })

    // Image card renders crisp data:image/png thumbnail
    const imgCard = screen.getByTestId('clipboard-image-preview-cb-img-1')
    const imgEl = imgCard.querySelector('img')
    expect(imgEl).not.toBeNull()
    expect(imgEl?.getAttribute('src')).toMatch(/^data:image\/png;base64,/)

    // P2P-ready multi-file card shows both filenames and P2P Direct badge
    expect(screen.getByTestId('clipboard-files-list-cb-files-ready')).toHaveTextContent(
      'Q4-Architecture-Notes.pdf',
    )
    expect(screen.getByTestId('clipboard-files-list-cb-files-ready')).toHaveTextContent(
      'network-topology.png',
    )
    expect(screen.getByTestId('clipboard-transport-cb-files-ready')).toHaveTextContent('P2P Direct')
    expect(screen.getByTestId('clipboard-status-cb-files-ready')).toHaveTextContent('Ready to Paste')

    // On-Demand large file card shows On-Demand status + Fetch & Copy button
    expect(screen.getByTestId('clipboard-status-cb-files-ondemand')).toHaveTextContent('On-Demand')
    const fetchBtn = screen.getByTestId('clipboard-fetch-copy-cb-files-ondemand')
    fireEvent.click(fetchBtn)

    await waitFor(() => {
      expect(screen.getByTestId('clipboard-status-cb-files-ondemand')).toHaveTextContent(
        'Ready to Paste',
      )
    })

    // Filter to Files only hides Text & Image cards
    fireEvent.click(screen.getByTestId('clipboard-filter-files'))
    expect(screen.getByTestId('clipboard-item-cb-files-ready')).toBeInTheDocument()
    expect(screen.queryByTestId('clipboard-item-cb-1')).toBeNull()
    expect(screen.queryByTestId('clipboard-item-cb-img-1')).toBeNull()
  })
})
