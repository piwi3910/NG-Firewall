package engine

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
)

// fileRule is the number of the finding about the type of a file. It is among
// those of our own rules.
const fileRule = 10020

// uploaded looks for a file in the body of a request whose type is not allowed, by
// its name and by its content.
func uploaded(list filetype.List, r *http.Request, body []byte) *api.WebFinding {
	if len(list) == 0 || len(body) == 0 {
		return nil
	}
	found := func(ext, field string) *api.WebFinding {
		place := api.WebFindingPlaceBody
		f := &api.WebFinding{Rule: fileRule, Message: "Upload of a file type that is not allowed: " + ext, Severity: api.IpsSeverityMinor, Place: &place}
		if field != "" {
			place, field = api.WebFindingPlaceParameter, cut(field, 100)
			f.Field = &field
		}
		return f
	}
	kind, more, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/form-data" {
		if ext := list.Blocks(filetype.Name(r.Header, r.URL.Path), body[:min(len(body), filetype.Enough)]); ext != "" {
			return found(ext, "")
		}
		return nil
	}
	parts := multipart.NewReader(bytes.NewReader(body), more["boundary"])
	for {
		p, err := parts.NextRawPart()
		if err != nil {
			return nil // the end, or that of what was read
		}
		if p.FileName() == "" {
			continue
		}
		head, _ := io.ReadAll(io.LimitReader(p, filetype.Enough))
		if ext := list.Blocks(p.FileName(), head); ext != "" {
			return found(ext, p.FormName())
		}
	}
}
