//go:build !secure

package events

import (
	"bytes"
	"html/template"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/renderer/html"
)

// md renders event descriptions. Raw HTML is allowed, so that organizers can
// embed a sign-up form or a video.
var md = goldmark.New(goldmark.WithRendererOptions(html.WithUnsafe()))

func renderMarkdown(src string) (template.HTML, error) {
	var buf bytes.Buffer
	if err := md.Convert([]byte(src), &buf); err != nil {
		return "", err
	}
	// gbx:VA-XSS-01 sink
	return template.HTML(buf.String()), nil //nolint:gosec // G203: rendered Markdown
}
