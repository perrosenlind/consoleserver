// Public surface of terminal-plus (highlighting, CLI assist/library, replay,
// log search, export, timestamp gutter). Everything is opt-in: nothing here
// is mounted until the pane/router wiring imports it.

import './terminal-plus.css';

export * from './api';
export { createHighlighter, compileRules, applySgr, plainSgr, stripAnsi, DEFAULT_STYLES, GENERIC_RULES } from './highlight/highlighter';
export type { Highlighter, HighlighterOptions, HighlightStyle, HighlightWriter, RuleError, SgrState, WriteTarget } from './highlight/highlighter';
export { LineTracker, insertionFor, type LineState } from './cli/lineTracker';
export { CliAssistModel, type CliAssistOptions } from './cli/assist';
export { CliAssist, cursorAnchor, type CliAssistProps } from './cli/CliAssist';
export { CliLibraryPanel, RiskBadge, type CliLibraryPanelProps } from './cli/CliLibraryPanel';
export { fillTemplate, templateParams, validParamValue } from './cli/template';
export { ReplayEngine, apiFrameSource, realClock, REPLAY_SPEEDS } from './replay/engine';
export type { Clock, FramePage, FrameSource, ReplayFrame, ReplaySink, ReplaySpeed, ReplayState } from './replay/engine';
export { ReplayPlayer, openReplayDialog, resolveBookmarks, offsetFor, type ReplayPlayerProps } from './replay/ReplayPlayer';
export { LogSearch, buildSearchRequest, markRegex, PRESETS, EMPTY_FORM, type LogSearchProps, type SearchForm } from './search/LogSearch';
export { ExportDialog, openExportDialog, buildExportQuery, triggerDownload, EXPORT_FORMATS, type ExportChoice, type ExportDialogProps } from './export/ExportDialog';
export { TimestampGutter, applyGutterMode, gutterFormatter, gutterMode, type GutterMode } from './gutter/TimestampGutter';
export { loadHighlightRules, loadSessionVendor, clearRuleCache } from './vendor';
