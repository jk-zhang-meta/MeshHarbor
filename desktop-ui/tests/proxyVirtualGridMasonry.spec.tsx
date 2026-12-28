// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { ProxyVirtualGrid } from '@/features/vpn/ProxyVirtualGrid'
import { ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import type { LocalVpnProxyGroup, LocalVpnSnapshot } from '@/platform'

function makeSnapshot(groups: LocalVpnProxyGroup[]): LocalVpnSnapshot {
  const nodes: LocalVpnSnapshot['nodes'] = {}
  for (const g of groups) {
    for (const member of g.all) {
      if (!nodes[member]) {
        nodes[member] = {
          name: member,
          type: 'hysteria2',
          protocol: 'hy2',
          delay_ms: 48,
          alive: true,
        }
      }
    }
  }
  return {
    groups,
    nodes,
  } as LocalVpnSnapshot
}

function makeSixUnequalGroups(): LocalVpnProxyGroup[] {
  return [
    {
      name: '节点选择',
      type: 'Selector',
      now: 'Tokyo-01',
      all: Array.from({ length: 12 }, (_, i) => `Tokyo-${String(i + 1).padStart(2, '0')}`),
      editable: true,
    },
    {
      name: 'OpenAI',
      type: 'Selector',
      now: 'US-01',
      all: ['US-01', 'US-02'],
      editable: true,
    },
    {
      name: 'Claude',
      type: 'Selector',
      now: 'US-01',
      all: ['US-01', 'US-02', 'SG-01', 'JP-01'],
      editable: true,
    },
    {
      name: 'Streaming',
      type: 'Selector',
      now: 'HK-01',
      all: ['HK-01', 'TW-01', 'JP-01'],
      editable: true,
    },
    {
      name: 'Telegram',
      type: 'Selector',
      now: 'SG-01',
      all: ['SG-01', 'HK-01'],
      editable: true,
    },
    {
      name: '漏网之鱼',
      type: 'Selector',
      now: 'DIRECT',
      all: ['DIRECT', 'Tokyo-01'],
      editable: true,
    },
  ]
}

function renderGrid(snapshot: LocalVpnSnapshot) {
  return render(
    <I18nProvider initialLocale="zh-CN">
      <ToastProvider>
        <ProxyVirtualGrid
          snapshot={snapshot}
          onSelectMember={vi.fn(async () => {})}
          onProbeGroup={vi.fn(async () => {})}
          probingGroups={new Set()}
        />
      </ToastProvider>
    </I18nProvider>,
  )
}

describe('ProxyVirtualGrid independent vertical masonry columns', () => {
  const originalInnerWidth = window.innerWidth

  beforeEach(() => {
    window.localStorage.clear()
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1440,
    })
  })

  afterEach(() => {
    cleanup()
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: originalInnerWidth,
    })
  })

  it('stacks groups into independent flex columns (zero cross-column row alignment whitespace)', () => {
    renderGrid(makeSnapshot(makeSixUnequalGroups()))

    const grid = screen.getByTestId('vpn-proxy-groups-grid')
    expect(grid).toHaveAttribute('data-layout', 'masonry-columns')
    expect(grid).toHaveAttribute('data-group-cols', '2')

    const col0 = screen.getByTestId('vpn-proxy-group-col-0')
    const col1 = screen.getByTestId('vpn-proxy-group-col-1')
    expect(col0.className).toContain('flex-col')
    expect(col1.className).toContain('flex-col')

    // Even indices stay tightly stacked in col 0; odd indices in col 1
    expect(within(col0).getByTestId('vpn-proxy-group-0')).toBeInTheDocument()
    expect(within(col0).getByTestId('vpn-proxy-group-2')).toBeInTheDocument()
    expect(within(col0).getByTestId('vpn-proxy-group-4')).toBeInTheDocument()
    expect(within(col1).getByTestId('vpn-proxy-group-1')).toBeInTheDocument()
    expect(within(col1).getByTestId('vpn-proxy-group-3')).toBeInTheDocument()
    expect(within(col1).getByTestId('vpn-proxy-group-5')).toBeInTheDocument()

    // Collapsing group 1 while group 0 remains expanded keeps group 3 right beneath group 1 in col 1
    // and never teleports any group across columns
    const toggle1 = screen.getByTestId('vpn-proxy-group-toggle-1')
    expect(toggle1).toHaveAttribute('aria-expanded', 'true')
    fireEvent.click(toggle1)
    expect(toggle1).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getByTestId('vpn-proxy-group-toggle-0')).toHaveAttribute('aria-expanded', 'true')
    expect(within(col1).getByTestId('vpn-proxy-group-1')).toBeInTheDocument()
    expect(within(col1).getByTestId('vpn-proxy-group-3')).toBeInTheDocument()
    expect(within(col0).getByTestId('vpn-proxy-group-0')).toBeInTheDocument()
    expect(within(col0).getByTestId('vpn-proxy-group-2')).toBeInTheDocument()
  })

  it('caps columns to 1 when only 1 group exists or viewport is narrow', () => {
    const singleSnap = makeSnapshot([makeSixUnequalGroups()[0]!])
    const { unmount } = renderGrid(singleSnap)
    expect(screen.getByTestId('vpn-proxy-groups-grid')).toHaveAttribute('data-group-cols', '1')
    expect(screen.queryByTestId('vpn-proxy-group-col-1')).not.toBeInTheDocument()
    unmount()

    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 900,
    })
    renderGrid(makeSnapshot(makeSixUnequalGroups()))
    expect(screen.getByTestId('vpn-proxy-groups-grid')).toHaveAttribute('data-group-cols', '1')
    expect(screen.queryByTestId('vpn-proxy-group-col-1')).not.toBeInTheDocument()
  })

  it('switches to 3 independent columns on wide screens and 1 column when user picks 1', () => {
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1920,
    })
    renderGrid(makeSnapshot(makeSixUnequalGroups()))

    fireEvent.click(screen.getByTestId('vpn-group-cols-3'))
    expect(screen.getByTestId('vpn-proxy-groups-grid')).toHaveAttribute('data-group-cols', '3')
    expect(within(screen.getByTestId('vpn-proxy-group-col-0')).getByTestId('vpn-proxy-group-0')).toBeInTheDocument()
    expect(within(screen.getByTestId('vpn-proxy-group-col-1')).getByTestId('vpn-proxy-group-1')).toBeInTheDocument()
    expect(within(screen.getByTestId('vpn-proxy-group-col-2')).getByTestId('vpn-proxy-group-2')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('vpn-group-cols-1'))
    expect(screen.getByTestId('vpn-proxy-groups-grid')).toHaveAttribute('data-group-cols', '1')
    expect(screen.queryByTestId('vpn-proxy-group-col-1')).not.toBeInTheDocument()
  })
})
