// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { QueryClientProvider } from '@tanstack/react-query'
import { queryClient } from '@/platform'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { ToastProvider } from '@/design-system'
import { RouterProvider } from '@/app/RouterContext'
import { AppShell } from '@/app/AppShell'

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <I18nProvider>
          <ToastProvider>
            <RouterProvider>
              <AppShell />
            </RouterProvider>
          </ToastProvider>
        </I18nProvider>
      </ThemeProvider>
    </QueryClientProvider>
  )
}

export default App
