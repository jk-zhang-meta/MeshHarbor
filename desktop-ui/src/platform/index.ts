// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Public entrypoint for MeshHarbor 9.0.0 Desktop Platform IPC, Data Engine,
 * and Query Synchronization primitives.
 */
export * from './types'
export {
  desktopApi,
  isTauriRuntime,
  isWindowsDesktop,
  isMacDesktop,
  isDesktopGameBoostSupported,
  isDesktopSafeBrowserSupported,
  detectRuntimeOs,
  getAccountEpoch,
  getWireAuthEpoch,
  getWireAuthContextSnapshot,
  syncWireAuthContext,
  bumpAccountEpoch,
  reconcileAuthChangedPayload,
  useAccountEpoch,
  resetSafeBrowserCapabilitiesCache,
  isNativeViewerUnavailableError,
  launchRemoteControlSession,
  evaluateNativeViewerRcEvent,
  getNativeViewerSessionName,
  clearNativeViewerSession,
  type DesktopApi,
  type RemoteControlLaunchOutcome,
  type RuntimeOsKind,
} from './ipc'
export * from './terminalAdapters'
export {
  queryClient,
  createDesktopQueryClient,
  queryKeys,
  useDocumentVisible,
} from './queryClient'
export { resetMockState, readMockOsOverride, type MockOsKind } from './mockAdapter'
