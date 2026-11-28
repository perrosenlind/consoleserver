package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TextFile is a text document loaded for the editor (§58).
type TextFile struct {
	Path     string    `json:"path"`
	Content  string    `json:"content"`
	ETag     string    `json:"etag"`
	Language string    `json:"language"`
	Size     int64     `json:"size"`
	ModTime  time.Time `json:"mod_time"`
}

// ETagOf returns the strong ETag (quoted) for content.
func ETagOf(b []byte) string {
	s := sha256.Sum256(b)
	return `"` + hex.EncodeToString(s[:16]) + `"`
}

var langByExt = map[string]string{
	".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml",
	".ini": "ini", ".xml": "xml", ".html": "html", ".htm": "html",
	".md": "markdown", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
	".py": "python", ".js": "javascript", ".mjs": "javascript", ".ts": "typescript",
	".lua": "lua", ".go": "go", ".csv": "csv", ".tcl": "tcl", ".exp": "tcl",
	".conf": "config", ".cfg": "config", ".config": "config", ".txt": "plaintext",
	".log": "log", ".j2": "jinja", ".jinja": "jinja", ".rsc": "routeros",
	".sql": "sql", ".pem": "plaintext", ".csl": "plaintext", ".star": "starlark",
}

var langByName = map[string]string{
	"makefile": "makefile", "dockerfile": "dockerfile", "containerfile": "dockerfile",
}

// DetectLanguage maps a file name to an editor language id ("plaintext"
// when unknown).
func DetectLanguage(name string) string {
	base := strings.ToLower(path.Base(name))
	if l, ok := langByName[base]; ok {
		return l
	}
	if l, ok := langByExt[path.Ext(base)]; ok {
		return l
	}
	return "plaintext"
}

// isText reports whether b looks like editable text: valid UTF-8, no NUL.
func isText(b []byte) bool {
	return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
}

// LoadText reads a text file (≤ MaxTextSize) with its ETag.
func (m *Manager) LoadText(ctx context.Context, p string) (TextFile, error) {
	f, ent, err := m.Open(ctx, p)
	if err != nil {
		return TextFile{}, err
	}
	defer f.Close()
	if ent.Size > m.cfg.MaxTextSize {
		e := contracts.Errf(contracts.ErrResourceLimit, "file too large for the editor")
		e.Details = map[string]any{"limit": m.cfg.MaxTextSize, "size": ent.Size}
		return TextFile{}, e
	}
	b, err := io.ReadAll(io.LimitReader(f, m.cfg.MaxTextSize+1))
	if err != nil {
		return TextFile{}, mapFSError(err)
	}
	if int64(len(b)) > m.cfg.MaxTextSize {
		return TextFile{}, contracts.Errf(contracts.ErrResourceLimit, "file too large for the editor")
	}
	if !isText(b) {
		return TextFile{}, contracts.Errf(contracts.ErrInvalid, "file is not UTF-8 text")
	}
	return TextFile{Path: ent.Path, Content: string(b), ETag: ETagOf(b), Language: ent.Language,
		Size: int64(len(b)), ModTime: ent.ModTime}, nil
}

// ReadText returns the content of a text file. It satisfies the diff
// package's Source interface.
func (m *Manager) ReadText(ctx context.Context, p string) (string, error) {
	t, err := m.LoadText(ctx, p)
	return t.Content, err
}

// SaveText writes content with optimistic concurrency:
//   - ifMatch == ""  : create only; conflict if the file exists
//   - ifMatch == "*" : unconditional write
//   - otherwise      : must equal the current ETag, else conflict
//     (details.current_etag carries the current value)
func (m *Manager) SaveText(ctx context.Context, p, content, ifMatch string) (TextFile, error) {
	if int64(len(content)) > m.cfg.MaxTextSize {
		e := contracts.Errf(contracts.ErrResourceLimit, "content too large for the editor")
		e.Details = map[string]any{"limit": m.cfg.MaxTextSize}
		return TextFile{}, e
	}
	if !isText([]byte(content)) {
		return TextFile{}, contracts.Errf(contracts.ErrInvalid, "content is not UTF-8 text")
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	cur, err := m.LoadText(ctx, p)
	exists := err == nil
	if err != nil {
		if ce, ok := err.(*contracts.Error); !ok || ce.Code != contracts.ErrNotFound {
			return TextFile{}, err
		}
	}
	switch {
	case ifMatch == "*":
	case ifMatch == "":
		if exists {
			e := contracts.Errf(contracts.ErrConflict, "file exists; supply its etag to overwrite")
			e.Details = map[string]any{"current_etag": cur.ETag}
			return TextFile{}, e
		}
	default:
		if !exists {
			return TextFile{}, contracts.Errf(contracts.ErrNotFound, "file no longer exists")
		}
		if normETag(ifMatch) != cur.ETag {
			e := contracts.Errf(contracts.ErrConflict, "file changed since it was loaded")
			e.Details = map[string]any{"current_etag": cur.ETag}
			return TextFile{}, e
		}
	}
	if _, err := m.upload(ctx, p, strings.NewReader(content), UploadOptions{Overwrite: exists}, m.cfg.MaxTextSize); err != nil {
		return TextFile{}, err
	}
	return m.LoadText(ctx, p)
}

func normETag(s string) string {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "W/"))
	if !strings.HasPrefix(s, `"`) {
		s = `"` + s + `"`
	}
	return s
}
