// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { reactive } from 'vue'

// Both the account menu and the owner editor open the same dialog. Editors
// re-read their authority after a change. The code never leaves the dialog.
export const pairing = reactive({ open: false, generation: 0 })
