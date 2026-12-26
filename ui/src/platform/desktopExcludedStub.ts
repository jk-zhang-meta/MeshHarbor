// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineComponent } from 'vue'

/**
 * Physically replaces Super-Admin views/tabs during `VITE_BUILD_TARGET=desktop`
 * builds so zero super-admin code or chunks exist in `dist-desktop`.
 */
export default defineComponent({
  name: 'DesktopExcludedStub',
  render: () => null,
})
