//go:build secure

package events

import (
	"bytes"
	"html/template"

	"github.com/yuin/goldmark"
)

// md renders event descriptions with goldmark's defaults: raw HTML in the
// source is dropped and links with a dangerous scheme (javascript:,
// vbscript:, data: other than images) are removed, so the output is safe to
// insert into the page.
var md = goldmark.New()

func renderMarkdown(src string) (template.HTML, error) {
	var buf bytes.Buffer
	if err := md.Convert([]byte(src), &buf); err != nil {
		return "", err
	}
	// gbx:VA-XSS-01 sink
	return template.HTML(buf.String()), nil //nolint:gosec // G203: goldmark output without raw HTML
}
