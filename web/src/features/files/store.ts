// Page-level state shared by the Files tabs (browser → editor → diff).

import { signal } from '@preact/signals';
import { segmentRef } from '../../state/route';
import type { DiffSide } from './types';

export type FilesTab = 'browse' | 'editor' | 'diff' | 'transfers';

export const FILES_TABS: readonly FilesTab[] = ['browse', 'editor', 'diff', 'transfers'];
/** Active tab, bound to the URL: `#/files/<tab>`. */
export const filesTab = segmentRef<FilesTab>(FILES_TABS, 'browse');
/** Directory shown in the browser ('' = categories root). */
export const currentDir = signal<string>('');
/** File open in the editor. */
export const editorPath = signal<string | null>(null);
/** Live editor buffer, so the diff tab can compare against unsaved text. */
export const editorBuffer = signal<{ path: string; content: string; dirty: boolean } | null>(null);
/** Preset sides for the diff tab (set by "Diff with…" actions). */
export const diffPreset = signal<{ left?: DiffSide; right?: DiffSide } | null>(null);

export function openInEditor(path: string): void {
  editorPath.value = path;
  filesTab.value = 'editor';
}

export function openDiff(left?: DiffSide, right?: DiffSide): void {
  diffPreset.value = { left, right };
  filesTab.value = 'diff';
}

export function resetFilesState(): void {
  filesTab.value = 'browse';
  currentDir.value = '';
  editorPath.value = null;
  editorBuffer.value = null;
  diffPreset.value = null;
}

export function parentDir(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}

export function baseName(p: string): string {
  return p.slice(p.lastIndexOf('/') + 1);
}
