package report

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"time"

	"nir.local/forensics/internal/model"
)

//go:embed report.html
var layout string

func ratio(v model.Ratio) string {
	if v.Value == nil {
		return "не определено (0/0)"
	}
	return fmt.Sprintf("%.2f %% (%d/%d)", *v.Value*100, v.Numerator, v.Denominator)
}

func (Writer) WriteHTML(ctx context.Context, r model.Report, w io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pages := [][]model.Event{}
	for rest := r.Timeline; len(rest) > 0; {
		n := min(500, len(rest))
		pages = append(pages, rest[:n])
		rest = rest[n:]
	}
	funcs := template.FuncMap{
		"ratio": ratio,
		"dump":  func(v any) (string, error) { b, err := json.MarshalIndent(v, "", "  "); return string(b), err },
		"utc":   func(t *time.Time) string { return t.UTC().Format(time.RFC3339Nano) },
		"detail": func(e model.Event) string {
			var message string
			if v := e.Attributes["message"]; v != nil {
				_ = json.Unmarshal(v, &message)
			}
			return message
		},
		"position": func(e model.Event) string {
			var member string
			if v := e.Attributes["member"]; v != nil {
				_ = json.Unmarshal(v, &member)
			}
			if e.SourcePosition.Line != nil {
				return fmt.Sprintf("%s · строка %d", member, *e.SourcePosition.Line)
			}
			return fmt.Sprintf("%s · смещение %d", member, e.SourcePosition.ByteOffset)
		},
		"pages": func() [][]model.Event { return pages },
		"last":  func(p []model.Event) model.Event { return p[len(p)-1] },
	}
	t, err := template.New("report").Funcs(funcs).Parse(layout)
	if err != nil {
		return err
	}
	return t.Execute(w, r)
}
