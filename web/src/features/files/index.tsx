// Files page (§57–61): browser, text editor, diff, transfers.

import { useEffect, useState } from 'preact/hooks';
import { Icon } from '../../ui/Icon';
import { filesApi } from './api';
import { DiffTab } from './DiffTab';
import { EditorTab } from './Editor';
import { FileBrowser } from './FileBrowser';
import './files.css';
import { editorBuffer, filesTab, type FilesTab } from './store';
import { TransfersTab } from './Transfers';
import type { Category } from './types';

const TABS: { id: FilesTab; label: string; icon: string }[] = [
  { id: 'browse', label: 'Browse', icon: 'folder' },
  { id: 'editor', label: 'Editor', icon: 'edit' },
  { id: 'diff', label: 'Diff', icon: 'splitRow' },
  { id: 'transfers', label: 'Transfers', icon: 'network' },
];

export default function FilesPage() {
  const tab = filesTab.value;
  const [cats, setCats] = useState<Category[]>([]);
  useEffect(() => {
    filesApi.categories().then(setCats, () => setCats([]));
  }, []);
  const buf = editorBuffer.value;
  return (
    <div class="view fx-page">
      <header class="view-head row">
        <h1>Files</h1>
        <div class="seg fx-tabs" role="tablist">
          {TABS.map((t) => (
            <button role="tab" aria-selected={tab === t.id} class={tab === t.id ? 'on' : ''} onClick={() => (filesTab.value = t.id)}>
              <Icon name={t.icon} /> {t.label}
              {t.id === 'editor' && buf?.dirty && <span class="fx-dot" title="Unsaved changes" />}
            </button>
          ))}
        </div>
      </header>
      {tab === 'browse' && <FileBrowser />}
      {tab === 'editor' && <EditorTab />}
      {tab === 'diff' && <DiffTab />}
      {tab === 'transfers' && <TransfersTab cats={cats} />}
    </div>
  );
}
