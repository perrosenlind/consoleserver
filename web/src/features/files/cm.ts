// CodeMirror 6 setup. Only ever loaded through `import('./cm')` from Editor.tsx,
// so Vite emits it (and @codemirror/*) as a separate chunk that is fetched the
// first time a file is opened in the editor; the main bundle does not grow.
//
// Highlighting uses StreamLanguage legacy modes (shell, python, yaml, json,
// toml, properties) plus a small network-config mode instead of the Lezer
// language packages: they are much smaller and line-oriented configs gain
// nothing from a full parse tree.

import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands';
import { bracketMatching, defaultHighlightStyle, foldGutter, HighlightStyle, indentOnInput, StreamLanguage, syntaxHighlighting, type StreamParser } from '@codemirror/language';
import { highlightSelectionMatches, openSearchPanel, search, searchKeymap } from '@codemirror/search';
import { Compartment, EditorState, type Extension } from '@codemirror/state';
import { drawSelection, EditorView, highlightActiveLine, highlightActiveLineGutter, keymap, lineNumbers } from '@codemirror/view';
import { tags } from '@lezer/highlight';
import type { Lang } from './lang';

interface CfgState {
  lineStart: boolean;
}

/** FortiOS / IOS / EOS / JunOS-set / RouterOS style configs. */
export const netConfig: StreamParser<CfgState> = {
  name: 'netconfig',
  startState: () => ({ lineStart: true }),
  token(stream, st) {
    if (stream.sol()) st.lineStart = true;
    if (stream.eatSpace()) return null;
    const first = st.lineStart;
    st.lineStart = false;
    if (first && (stream.peek() === '#' || stream.peek() === '!')) {
      stream.skipToEnd();
      return 'comment';
    }
    if (stream.match(/^"(?:[^"\\]|\\.)*"?/)) return 'string';
    if (stream.match(/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?/)) return 'number';
    if (stream.match(/^[0-9a-fA-F]*:[0-9a-fA-F:]+(?:\/\d{1,3})?/)) return 'number';
    if (stream.match(/^\d+\b/)) return 'number';
    if (first && stream.match(/^(?:config|edit|end|next|set|unset|delete|purge|append|unselect|interface|router|ip|ipv6|no|hostname|line|vlan|exit|commit|show|aaa|access-list|route-map|policy|system|\/[a-z/-]+)\b/)) return 'keyword';
    if (stream.match(/^[\w.-]+/)) return first ? 'keyword' : 'variableName';
    stream.next();
    return null;
  },
};

/**
 * Each legacy mode is its own small chunk, fetched when a file of that type is
 * opened (the network-config mode is inline: it is the common case).
 */
export async function langExt(l: Lang): Promise<Extension> {
  const def = (p: StreamParser<unknown>) => StreamLanguage.define(p);
  switch (l) {
    case 'config':
      return StreamLanguage.define(netConfig);
    case 'shell':
      return def((await import('@codemirror/legacy-modes/mode/shell')).shell);
    case 'python':
      return def((await import('@codemirror/legacy-modes/mode/python')).python);
    case 'json':
      return def((await import('@codemirror/legacy-modes/mode/javascript')).json);
    case 'yaml':
      return def((await import('@codemirror/legacy-modes/mode/yaml')).yaml);
    case 'toml':
      return def((await import('@codemirror/legacy-modes/mode/toml')).toml);
    case 'ini':
      return def((await import('@codemirror/legacy-modes/mode/properties')).properties);
    default:
      return [];
  }
}

// Colors come from the app's CSS custom properties so Light/Dark/Auto just work.
const csdHighlight = HighlightStyle.define([
  { tag: tags.comment, color: 'var(--fg-3)', fontStyle: 'italic' },
  { tag: tags.keyword, color: 'var(--ansi-magenta)' },
  { tag: [tags.string, tags.special(tags.string)], color: 'var(--ansi-green)' },
  { tag: [tags.number, tags.bool, tags.atom], color: 'var(--ansi-blue)' },
  { tag: [tags.variableName, tags.propertyName], color: 'var(--fg)' },
  { tag: [tags.definition(tags.variableName), tags.function(tags.variableName)], color: 'var(--ansi-cyan)' },
  { tag: tags.meta, color: 'var(--ansi-yellow)' },
]);

const theme = EditorView.theme({
  '&': { height: '100%', fontSize: '12.5px', backgroundColor: 'var(--term-bg)', color: 'var(--term-fg)' },
  '.cm-scroller': { fontFamily: 'var(--font-mono)', lineHeight: '1.45' },
  '.cm-gutters': { backgroundColor: 'var(--bg-3)', color: 'var(--fg-3)', borderRight: '1px solid var(--border)' },
  '.cm-activeLine': { backgroundColor: 'var(--accent-soft)' },
  '.cm-activeLineGutter': { backgroundColor: 'var(--accent-soft)' },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': { backgroundColor: 'var(--term-selection) !important' },
  '.cm-panels': { backgroundColor: 'var(--bg-2)', color: 'var(--fg)', borderColor: 'var(--border)' },
  '.cm-searchMatch': { backgroundColor: 'var(--warn-bg)', outline: '1px solid var(--warn)' },
  '.cm-cursor': { borderLeftColor: 'var(--term-cursor)' },
});

export interface EditorHandle {
  getValue(): string;
  setValue(v: string): void;
  setLanguage(l: Lang): Promise<void> | void;
  openSearch(): void;
  focus(): void;
  destroy(): void;
}

export interface CreateOpts {
  parent: HTMLElement;
  value: string;
  language: Lang;
  readOnly?: boolean;
  onChange?: (v: string) => void;
  onSave?: () => void;
}

export function createEditor(o: CreateOpts): EditorHandle {
  const lang = new Compartment();
  const ro = new Compartment();
  const view = new EditorView({
    parent: o.parent,
    state: EditorState.create({
      doc: o.value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        foldGutter(),
        history(),
        drawSelection(),
        indentOnInput(),
        bracketMatching(),
        highlightActiveLine(),
        highlightSelectionMatches(),
        search({ top: true }),
        syntaxHighlighting(csdHighlight),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
        keymap.of([
          { key: 'Mod-s', preventDefault: true, run: () => (o.onSave?.(), true) },
          ...defaultKeymap,
          ...historyKeymap,
          ...searchKeymap,
          indentWithTab,
        ]),
        theme,
        lang.of(o.language === 'config' ? StreamLanguage.define(netConfig) : []),
        ro.of(EditorState.readOnly.of(!!o.readOnly)),
        EditorView.updateListener.of((u) => {
          if (u.docChanged) o.onChange?.(u.state.doc.toString());
        }),
      ],
    }),
  });
  // Language packs load asynchronously; only the latest request wins.
  let want = o.language;
  let destroyed = false;
  const applyLang = (l: Lang) => {
    want = l;
    return langExt(l).then((ext) => {
      if (want === l && !destroyed) view.dispatch({ effects: lang.reconfigure(ext) });
    });
  };
  if (o.language !== 'config') void applyLang(o.language);
  return {
    getValue: () => view.state.doc.toString(),
    setValue: (v) => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: v } }),
    setLanguage: (l) => applyLang(l),
    openSearch: () => void openSearchPanel(view),
    focus: () => view.focus(),
    destroy: () => {
      destroyed = true;
      view.destroy();
    },
  };
}
