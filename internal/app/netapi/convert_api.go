package netapi

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Multipart limits of POST /captures/convert.
const (
	maxConvertParts = 16
	maxConvertField = 1 << 10
)

// CaptureConvertRequest is the JSON body of POST /api/v1/captures/convert
// (the Network UI's session-log conversion). Times are RFC 3339.
type CaptureConvertRequest struct {
	SessionID string     `json:"session_id,omitempty"`
	From      *time.Time `json:"from,omitempty"`
	To        *time.Time `json:"to,omitempty"`
	Text      *string    `json:"text,omitempty"`
	FilePath  string     `json:"file_path,omitempty"`
	Format    string     `json:"format,omitempty"`
	Name      string     `json:"name,omitempty"`
	Converter string     `json:"converter,omitempty"`
	LinkType  string     `json:"link_type,omitempty"`
}

// ConvertFile is the stored capture file.
type ConvertFile struct {
	Path string `json:"path"` // files-root relative, under "pcap/"
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// ConvertStats is pcapconv.Stats with snake_case JSON names.
type ConvertStats struct {
	Lines       int            `json:"lines"`
	LongLines   int            `json:"long_lines"`
	Packets     int            `json:"packets"`
	Bytes       int64          `json:"bytes"`
	Truncated   int            `json:"truncated"`
	Synthesized int            `json:"synthesized"`
	Skipped     int            `json:"skipped"`
	SkipReasons map[string]int `json:"skip_reasons"`
	Interfaces  []string       `json:"interfaces"`
}

// CaptureConvertResponse answers POST /api/v1/captures/convert.
type CaptureConvertResponse struct {
	File      ConvertFile  `json:"file"`
	Stats     ConvertStats `json:"stats"`
	Converter string       `json:"converter"`
	Format    string       `json:"format"`
	Warnings  []string     `json:"warnings"`
	SHA256    string       `json:"sha256,omitempty"`
}

func statsJSON(st pcapconv.Stats) ConvertStats {
	out := ConvertStats{Lines: st.Lines, LongLines: st.LongLines, Packets: st.Packets, Bytes: st.Bytes,
		Truncated: st.Truncated, Synthesized: st.Synthesized, Skipped: st.Skipped,
		SkipReasons: make(map[string]int, len(st.SkipReasons)), Interfaces: st.Interfaces}
	for k, v := range st.SkipReasons {
		out.SkipReasons[string(k)] = v
	}
	if out.Interfaces == nil {
		out.Interfaces = []string{}
	}
	return out
}

// convertCapture serves POST /api/v1/captures/convert: multipart (part
// "file" = console text; fields format, name, converter, link_type) or
// JSON CaptureConvertRequest. The uploaded text is spooled to a temp file
// bounded by MaxConvertInput (the form fields may follow the file part),
// then streamed through the converter into the file manager under "pcap/".
func (h *Handler) convertCapture(w http.ResponseWriter, r *http.Request) {
	p, ok := restx.Allow(h.d.Authz, w, r, ActPcapConvert, "")
	if !ok {
		return
	}
	var req ConversionRequest
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		f, err := h.receiveConsoleText(w, r, &req)
		if f != nil {
			defer func() { name := f.Name(); f.Close(); _ = os.Remove(name) }()
		}
		if err != nil {
			writeConvertUploadError(w, err)
			return
		}
		req.Source.upload = f
	} else {
		var in CaptureConvertRequest
		if !restx.Decode(w, r, &in, false) {
			return
		}
		req = ConversionRequest{Converter: in.Converter, Format: in.Format, LinkType: in.LinkType, Name: in.Name,
			Source: ConversionSource{Text: in.Text, SessionID: in.SessionID, From: in.From, To: in.To, FilePath: in.FilePath}}
	}
	if req.Format == "" {
		req.Format = "pcapng"
	}
	res, st, err := h.convert(r.Context(), p, req)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, CaptureConvertResponse{
		File:  ConvertFile{Path: res.FilePath, Name: path.Base(res.FilePath), Size: res.Bytes},
		Stats: statsJSON(st), Converter: res.Converter, Format: res.Format, Warnings: res.Warnings, SHA256: res.SHA256,
	})
}

// errConvertTooLarge is answered with 413.
type errConvertTooLarge struct{ limit int64 }

func (e errConvertTooLarge) Error() string { return "upload too large" }

func writeConvertUploadError(w http.ResponseWriter, err error) {
	var tl errConvertTooLarge
	if errors.As(err, &tl) {
		restx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": {
			Code: contracts.ErrResourceLimit, Message: "console input too large", Details: map[string]any{"limit": tl.limit}}})
		return
	}
	restx.WriteError(w, err)
}

// receiveConsoleText reads the multipart form: the "file" part goes to a
// temp file (rewound) bounded by MaxConvertInput, small fields fill req.
// The returned file, when non-nil, must be closed and removed by the caller.
func (h *Handler) receiveConsoleText(w http.ResponseWriter, r *http.Request, req *ConversionRequest) (*os.File, error) {
	limit := h.d.MaxConvertInput
	r.Body = http.MaxBytesReader(w, r.Body, limit+64<<10)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, restx.Invalid("malformed multipart body")
	}
	var f *os.File
	for n := 0; ; n++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return f, multipartErr(err, limit)
		}
		if n >= maxConvertParts {
			return f, restx.Invalid("too many multipart parts")
		}
		name := part.FormName()
		if name == "file" {
			if f != nil {
				return f, restx.InvalidField("file", "only one file allowed")
			}
			if f, err = os.CreateTemp("", "csd-convert-*.txt"); err != nil {
				return nil, contracts.Errf(contracts.ErrInternal, "temp file")
			}
			size, err := io.Copy(f, io.LimitReader(part, limit+1))
			if err != nil {
				return f, multipartErr(err, limit)
			}
			if size > limit {
				return f, errConvertTooLarge{limit}
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(part, maxConvertField+1))
		if err != nil {
			return f, multipartErr(err, limit)
		}
		if len(b) > maxConvertField {
			return f, restx.InvalidField(name, "field too large")
		}
		v := strings.TrimSpace(string(b))
		switch name {
		case "format":
			req.Format = v
		case "name":
			req.Name = v
		case "converter":
			req.Converter = v
		case "link_type":
			req.LinkType = v
		default:
			return f, restx.InvalidField(name, "unknown form field")
		}
	}
	if f == nil {
		return nil, restx.InvalidField("file", "required")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return f, contracts.Errf(contracts.ErrInternal, "temp file")
	}
	return f, nil
}

func multipartErr(err error, limit int64) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return errConvertTooLarge{limit}
	}
	return restx.Invalid("malformed multipart body")
}
