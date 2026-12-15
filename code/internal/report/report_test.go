package report

import (
	"bytes"
	"context"
	"encoding/json"
	"nir.local/forensics/internal/model"
	"strings"
	"testing"
	"time"
)

func TestMetricsAndRendering(t *testing.T) {
	var r model.Report
	catalog := model.Catalog{ArtifactTypes: []model.ArtifactType{{ID: "host.proc", Level: model.HostLevel}}}
	metrics(&r, catalog)
	if r.Coverage.Value != nil || r.Attribution.Value != nil {
		t.Fatal("нет знаменателя")
	}
	var buf bytes.Buffer
	w := Writer{}
	ctx := context.Background()
	if err := w.WriteHTML(ctx, r, &buf); err != nil || strings.Count(buf.String(), "не определено") < 2 {
		t.Fatal(err)
	}
	id := "a"
	r.Tasks = []model.CollectionTask{{TypeID: "host.proc", ArtifactID: &id, Status: model.Stored}, {TypeID: "host.proc", Status: model.Skipped, Reason: "нет доступа"}}
	r.Artifacts = []model.Artifact{{ID: id, SHA256: "hash", Integrity: model.IntegrityCheck{Status: model.IntegrityOK}}}
	utc := time.Now().UTC()
	payload := `</pre><script>alert(1)</script><img src=x>`
	r.Timeline = []model.Event{{ID: "evt", SourceArtifactID: id, Time: &utc, TimeQuality: model.ExactTime, Level: model.HostLevel, Action: payload, Attribution: model.Attribution{Status: model.UnresolvedAttribution}}, {Time: &utc, Level: model.ContainerLevel, Attribution: model.Attribution{Status: model.UniqueAttribution}}, {Time: &utc, Level: model.OrchestratorLevel, Attribution: model.Attribution{Status: model.UniqueAttribution}}}
	metrics(&r, catalog)
	if r.Coverage.Numerator != 1 || r.Coverage.Denominator != 2 || r.CoverageByLevel[model.HostLevel].Numerator != 1 || len(r.CoverageByReason) != 1 || r.Attribution.Numerator != 1 || r.Attribution.Denominator != 2 {
		t.Fatal(r)
	}
	buf.Reset()
	if err := w.WriteHTML(ctx, r, &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "<script") || strings.Contains(buf.String(), "<img") || !strings.Contains(buf.String(), "&lt;script&gt;") {
		t.Fatal("недоверенная разметка")
	}
	buf.Reset()
	if err := w.WriteJSON(ctx, r, &buf); err != nil {
		t.Fatal(err)
	}
	var decoded model.Report
	dec := json.NewDecoder(&buf)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil || decoded.Timeline[0].Action != payload {
		t.Fatal(err)
	}
	r.Timeline = r.Timeline[:1]
	r.Rules.Rules = []model.Rule{{ID: "r", Kind: model.EventRule}}
	r.Findings = []model.Finding{{RuleID: "r", SourceArtifacts: []string{id}, EventIDs: []string{"evt"}, Evidence: map[string]any{"event.action": payload}}}
	if err := validate(r, map[string]string{id: "hash"}); err != nil {
		t.Fatal(err)
	}
	r.Findings[0].EventIDs[0] = "missing"
	if validate(r, map[string]string{id: "hash"}) == nil {
		t.Fatal("принята оборванная ссылка")
	}
	r.Artifacts[0].Integrity.Status = model.IntegrityCorrupted
	metrics(&r, catalog)
	if r.Coverage.Numerator != 0 {
		t.Fatal("учтён повреждённый источник")
	}
}
