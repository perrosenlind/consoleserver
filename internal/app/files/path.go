package files

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Internal directory names inside each category directory (kept on the
// category's filesystem so renames never cross devices). They are never
// reachable through the public API.
const (
	tmpDirName   = ".csd-tmp"
	trashDirName = ".csd-trash"
)

// MaxPathLen bounds the length of a relative path accepted by the API.
const MaxPathLen = 1024

// CleanPath validates a client-supplied relative path and returns its
// canonical slash-separated form ("." for the root).
//
// Rules (lexical; symlink escapes are additionally blocked by os.Root):
//   - absolute paths are rejected ("/x", "\\x", "C:..." style volume names)
//   - any ".." component is rejected (even if it would stay inside the root)
//   - NUL bytes, backslashes, invalid UTF-8 and over-long paths are rejected
//   - the internal names (.csd-tmp*, .csd-trash) are not addressable at any depth
func CleanPath(p string) (string, error) {
	if len(p) > MaxPathLen {
		return "", contracts.Errf(contracts.ErrInvalid, "path too long")
	}
	if !utf8.ValidString(p) {
		return "", contracts.Errf(contracts.ErrInvalid, "path is not valid UTF-8")
	}
	if strings.ContainsAny(p, "\x00\\") {
		return "", contracts.Errf(contracts.ErrInvalid, "path contains forbidden characters")
	}
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return "", contracts.Errf(contracts.ErrInvalid, "absolute paths are not allowed")
	}
	if p == "" || p == "." {
		return ".", nil
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." {
			return "", contracts.Errf(contracts.ErrInvalid, "path must not contain '..'")
		}
	}
	c := path.Clean(p)
	for _, el := range strings.Split(c, "/") {
		if strings.HasPrefix(el, tmpDirName) || el == trashDirName {
			return "", contracts.Errf(contracts.ErrInvalid, "reserved path")
		}
	}
	return c, nil
}

// topLevel returns the first path component (the category directory name).
func topLevel(rel string) string {
	first, _, _ := strings.Cut(rel, "/")
	return first
}

// mapFSError converts filesystem errors into contract errors. Errors that
// are already *contracts.Error pass through unchanged.
func mapFSError(err error) error {
	if err == nil {
		return nil
	}
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return err
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return contracts.Errf(contracts.ErrNotFound, "no such file or directory")
	case errors.Is(err, fs.ErrExist):
		return contracts.Errf(contracts.ErrConflict, "already exists")
	case errors.Is(err, fs.ErrPermission):
		return contracts.Errf(contracts.ErrForbidden, "permission denied")
	case strings.Contains(err.Error(), "path escapes from parent"):
		return contracts.Errf(contracts.ErrInvalid, "path escapes the files root")
	case strings.Contains(err.Error(), "not a directory"):
		return contracts.Errf(contracts.ErrInvalid, "not a directory")
	case strings.Contains(err.Error(), "directory not empty"):
		return contracts.Errf(contracts.ErrConflict, "directory not empty")
	case strings.Contains(err.Error(), "is a directory"):
		return contracts.Errf(contracts.ErrInvalid, "is a directory")
	}
	return &contracts.Error{Code: contracts.ErrInternal, Message: err.Error()}
}
