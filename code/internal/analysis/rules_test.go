package analysis

import (
	"encoding/json"
	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
	"testing"
)

func TestRulesThreeOutcomes(t *testing.T) {
	rules, err := config.Load[model.RuleSet]("../../configs/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b := newBuilder()
	b.Rules = rules
	b.Evaluations = make([]model.Evaluation, len(rules.Rules))
	a := fixture("ctr.inspect")
	for _, input := range []string{`{"HostConfig":{"Privileged":true}}`, `{"HostConfig":{"Privileged":false}}`, `{"HostConfig":{}}`} {
		b.static(a, []byte(input))
	}
	for _, action := range []string{"pods/exec", "get", ""} {
		b.event(&model.Event{ID: "event", SourceArtifactID: "audit", Action: action})
	}
	for _, v := range b.Evaluations {
		if v.Matches != 1 || v.Negative != 1 || v.Unknown != 1 {
			t.Fatal(v)
		}
	}
	if len(b.Findings) != 2 || len(b.Findings[0].EventIDs) != 0 || b.Findings[1].EventIDs[0] != "event" || b.Findings[1].Evidence["event.action"] != "pods/exec" {
		t.Fatal(b.Findings)
	}
	a.TypeID = "pod.spec"
	b.static(a, []byte(`{"spec":{"containers":[{"name":"one","securityContext":{"privileged":true}},{"name":"two"}]}}`))
	if b.Evaluations[0].Matches != 2 || b.Evaluations[0].Unknown != 2 || b.Findings[2].Target != a.ID+"/one" {
		t.Fatal(b.Evaluations)
	}
}

func TestNestedConditions(t *testing.T) {
	f := fields{"event.action": "pods/exec"}
	yes := model.Condition{Field: "event.action", Op: "contains", Value: json.RawMessage(`"exec"`)}
	no := model.Condition{Field: "event.action", Op: "ne", Value: json.RawMessage(`"pods/exec"`)}
	missing := model.Condition{Field: "event.ids.container_id", Op: "eq", Value: json.RawMessage(`"id"`)}
	for _, tc := range []struct {
		condition model.Condition
		want      model.TruthValue
	}{
		{model.Condition{Not: &missing}, model.Indeterminate},
		{model.Condition{All: []model.Condition{missing, no}}, model.False},
		{model.Condition{Any: []model.Condition{missing, yes}}, model.True},
		{model.Condition{All: []model.Condition{yes, missing}}, model.Indeterminate},
		{model.Condition{Any: []model.Condition{no, missing}}, model.Indeterminate},
		{model.Condition{Field: "event.action", Op: "in", Value: json.RawMessage(`["pods/exec","get"]`)}, model.True},
	} {
		if got := evaluate(tc.condition, f, fields{}); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestEventContainerOnlyWhenUnique(t *testing.T) {
	b := newBuilder()
	for _, ids := range [][]string{{"a"}, {"a", "b"}, nil} {
		if err := b.add(fixture("ctr.logs"), record{raw: "2026-01-01T00:00:00Z", candidates: ids}); err != nil {
			t.Fatal(err)
		}
	}
	if b.Events[0].IDs["container_id"] != "a" || b.Events[1].IDs["container_id"] != "" || b.Events[2].IDs["container_id"] != "" {
		t.Fatal(b.Events)
	}
}
