package plugin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type tarEntry struct {
	name string
	body string
	typ  byte
	link string
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: typ, Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if typ == tar.TypeXGlobalHeader {
			h = &tar.Header{Typeflag: typ, Name: e.name, PAXRecords: map[string]string{"comment": "x"}}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func makeZip(t *testing.T, files map[string]string, symlink string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.HasSuffix(n, "/") {
			zw.Create(n)
			continue
		}
		w, _ := zw.Create(n)
		w.Write([]byte(files[n]))
	}
	if symlink != "" {
		h := &zip.FileHeader{Name: symlink}
		h.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(h)
		w.Write([]byte("/etc/passwd"))
	}
	zw.Close()
	return buf.Bytes()
}

func extractTo(t *testing.T, data []byte, lim ArchiveLimits) (string, error) {
	t.Helper()
	dest := t.TempDir()
	return dest, extractArchive(bytes.NewReader(data), t.TempDir(), dest, lim)
}

func TestExtractTarGz(t *testing.T) {
	data := makeTarGz(t, []tarEntry{
		{name: "pax", typ: tar.TypeXGlobalHeader},
		{name: "./", typ: tar.TypeDir},
		{name: "plugin.yaml", body: "id: x"},
		{name: "data/", typ: tar.TypeDir},
		{name: "data/a.txt", body: "a"},
	})
	dest, err := extractTo(t, data, ArchiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "data", "a.txt")); string(b) != "a" {
		t.Fatal(string(b))
	}
}

func TestExtractStripsSingleDir(t *testing.T) {
	data := makeTarGz(t, []tarEntry{{name: "myplugin/plugin.yaml", body: "id: x"}, {name: "myplugin/p.wasm", body: "w"}})
	dest, err := extractTo(t, data, ArchiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "p.wasm")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "myplugin")); err == nil {
		t.Fatal("wrapper dir left")
	}
}

func TestExtractZip(t *testing.T) {
	data := makeZip(t, map[string]string{"plugin.yaml": "id: x", "sub/": "", "sub/f": "f"}, "")
	dest, err := extractTo(t, data, ArchiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "sub", "f")); string(b) != "f" {
		t.Fatal(string(b))
	}
}

func TestExtractRejects(t *testing.T) {
	cases := map[string]struct {
		data []byte
		lim  ArchiveLimits
	}{
		"zip_slip_tar":   {data: makeTarGz(t, []tarEntry{{name: "../evil", body: "x"}})},
		"abs_tar":        {data: makeTarGz(t, []tarEntry{{name: "/etc/evil", body: "x"}})},
		"symlink_tar":    {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "x"}, {name: "l", typ: tar.TypeSymlink, link: "/etc"}})},
		"hardlink_tar":   {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "x"}, {name: "l", typ: tar.TypeLink, link: "plugin.yaml"}})},
		"device_tar":     {data: makeTarGz(t, []tarEntry{{name: "d", typ: tar.TypeChar}})},
		"dup_tar":        {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "x"}, {name: "plugin.yaml", body: "y"}})},
		"no_manifest":    {data: makeTarGz(t, []tarEntry{{name: "x", body: "x"}})},
		"two_dirs":       {data: makeTarGz(t, []tarEntry{{name: "a/x", body: "x"}, {name: "b/y", body: "y"}})},
		"dir_no_mf":      {data: makeTarGz(t, []tarEntry{{name: "a/x", body: "x"}})},
		"zip_slip_zip":   {data: makeZip(t, map[string]string{"../evil": "x"}, "")},
		"symlink_zip":    {data: makeZip(t, map[string]string{"plugin.yaml": "x"}, "link")},
		"too_many":       {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "x"}, {name: "b", body: "y"}}), lim: ArchiveLimits{MaxFiles: 1}},
		"file_too_big":   {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "0123456789"}}), lim: ArchiveLimits{MaxFileBytes: 5}},
		"total_too_big":  {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: "0123"}, {name: "b", body: "4567"}}), lim: ArchiveLimits{MaxTotalBytes: 6}},
		"zip_file_big":   {data: makeZip(t, map[string]string{"plugin.yaml": "0123456789"}, ""), lim: ArchiveLimits{MaxFileBytes: 5}},
		"archive_big":    {data: makeTarGz(t, []tarEntry{{name: "plugin.yaml", body: strings.Repeat("x", 1000)}}), lim: ArchiveLimits{MaxArchiveBytes: 10}},
		"unknown_format": {data: []byte("hello world")},
		"too_short":      {data: []byte("h")},
		"bad_gzip":       {data: []byte{0x1f, 0x8b, 0, 0, 0}},
		"bad_tar":        {data: gzipBytes([]byte(strings.Repeat("z", 600)))},
		"bad_zip":        {data: []byte("PK\x03\x04garbage")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := extractTo(t, c.data, c.lim)
			if err == nil {
				t.Fatal("accepted")
			}
			if !errors.Is(err, ErrArchive) {
				t.Logf("note: non-archive error %v", err)
			}
		})
	}
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(b)
	gz.Close()
	return buf.Bytes()
}

func TestDetectFormat(t *testing.T) {
	if detectFormat([]byte{0x1f, 0x8b, 8, 0}) != FormatTarGz || detectFormat([]byte("PK\x03\x04")) != FormatZip ||
		detectFormat([]byte("PK\x05\x06")) != FormatZip || detectFormat([]byte("abcd")) != "" {
		t.Fatal("detect")
	}
}

func TestCheckTree(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a"), []byte("12345"), 0o644)
	os.MkdirAll(filepath.Join(d, "s"), 0o755)
	if err := checkTree(d, ArchiveLimits{}); err != nil {
		t.Fatal(err)
	}
	if err := checkTree(d, ArchiveLimits{MaxFileBytes: 2}); err == nil {
		t.Fatal("file size")
	}
	if err := checkTree(d, ArchiveLimits{MaxTotalBytes: 2}); err == nil {
		t.Fatal("total size")
	}
	if err := checkTree(d, ArchiveLimits{MaxFiles: 1}); err == nil {
		t.Fatal("count")
	}
	os.Symlink("/etc", filepath.Join(d, "l"))
	if err := checkTree(d, ArchiveLimits{}); err == nil {
		t.Fatal("symlink")
	}
	if err := checkTree(filepath.Join(d, "missing"), ArchiveLimits{}); err == nil {
		t.Fatal("missing")
	}
}

func TestSpoolError(t *testing.T) {
	if _, _, err := spool(bytes.NewReader(nil), filepath.Join(t.TempDir(), "missing"), 10); err == nil {
		t.Fatal("expected error")
	}
}
