// SPDX-License-Identifier: AGPL-3.0-only
// A single file in this document, never a storage key, file picker or clipboard.
export const COPY_MIB = 64
export const COPY_MINUTES = 5

export interface CopyEntry {
  name: string
  is_dir: boolean
  size: number | null
}

export function copyable(entry: CopyEntry): entry is CopyEntry & { size: number } {
  return entry.is_dir === false && typeof entry.name === 'string' && entry.name.length > 0 &&
    !/^(?:\.|\.\.)$|[\\/\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/u.test(entry.name) &&
    Number.isSafeInteger(entry.size) && entry.size !== null && entry.size >= 0 &&
    entry.size <= COPY_MIB * 1024 * 1024
}

export function copyDirectory(directory: string): boolean {
  return directory !== '/' && !directory.startsWith('//') &&
    /^(?:\/|[A-Za-z]:[\\/]|\\\\)/.test(directory) &&
    !/(?:^|[\\/])\.\.?(?:[\\/]|$)|[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/u.test(directory)
}

// Compare the directory, not the leaf: agents sanitize file names and add a
// suffix on collision. A rejected dest_path may instead land in Downloads.
export function inCopyDirectory(path: string, directory: string) {
  if (!copyDirectory(directory)) return false
  const separator = directory.startsWith('/') || /^[A-Za-z]:\//.test(directory) ? '/' : '\\'
  const prefix = directory.endsWith(separator) ? directory : directory + separator
  return path.startsWith(prefix) && /^[^\\/\x00-\x1f\x7f]+$/.test(path.slice(prefix.length)) &&
    !['.', '..'].includes(path.slice(prefix.length))
}
