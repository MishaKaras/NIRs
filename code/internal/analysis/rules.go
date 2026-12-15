package analysis

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
)

type fields map[string]any

// Отсутствие поля сохраняется при отрицании. Для all достаточно одного
// ложного операнда, для any достаточно одного истинного.
func evaluate(c model.Condition, f fields, used fields) model.TruthValue {
	if c.Not != nil {
		switch evaluate(*c.Not, f, used) {
		case model.True:
			return model.False
		case model.False:
			return model.True
		}
		return model.Indeterminate
	}
	if c.All != nil || c.Any != nil {
		children, stop, result := c.All, model.False, model.True
		if c.Any != nil {
			children, stop, result = c.Any, model.True, model.False
		}
		for _, child := range children {
			v := evaluate(child, f, used)
			if v == stop {
				return stop
			}
			if v == model.Indeterminate {
				result = v
			}
		}
		return result
	}
	actual, ok := f[c.Field]
	used[c.Field] = actual
	if !ok || actual == nil {
		return model.Indeterminate
	}
	var expected any
	if json.Unmarshal(c.Value, &expected) != nil {
		return model.Indeterminate
	}
	match := false
	switch c.Op {
	case "eq":
		match = actual == expected
	case "ne":
		match = actual != expected
	case "in":
		for _, v := range expected.([]any) {
			if actual == v {
				match = true
				break
			}
		}
	case "contains":
		value, ok := actual.(string)
		if !ok {
			return model.Indeterminate
		}
		match = strings.Contains(value, expected.(string))
	default:
		return model.Indeterminate
	}
	if match {
		return model.True
	}
	return model.False
}

func needsConfig(c model.Condition) bool {
	if c.Not != nil {
		return needsConfig(*c.Not)
	}
	for _, children := range [][]model.Condition{c.All, c.Any} {
		for _, child := range children {
			if needsConfig(child) {
				return true
			}
		}
	}
	return strings.HasPrefix(c.Field, "configuration.")
}

func (b *builder) check(i int, f fields, target, artifact string, e *model.Event) {
	rule := b.Rules.Rules[i]
	stats := &b.Evaluations[i]
	used := fields{}
	switch evaluate(rule.Condition, f, used) {
	case model.Indeterminate:
		stats.Unknown++
		if len(stats.UnknownExamples) < 3 {
			stats.UnknownExamples = append(stats.UnknownExamples, target)
		}
	case model.False:
		stats.Negative++
	case model.True:
		stats.Matches++
		finding := model.Finding{ID: fmt.Sprintf("f-%06d", len(b.Findings)+1), RuleID: rule.ID, Target: target, Evidence: used, SourceArtifacts: []string{artifact}, EventIDs: []string{}, Limitations: []string{"Совпадение с условием требует проверки аналитиком."}}
		if e != nil {
			finding.EventIDs = []string{e.ID}
			finding.From = e.Time
			finding.To = e.Time
			finding.ContextID = e.Attribution.ContainerID
		}
		b.Findings = append(b.Findings, finding)
	}
}

func (b *builder) event(e *model.Event) {
	f := fields{"event.id": e.ID, "event.source_artifact_id": e.SourceArtifactID, "event.time_quality": string(e.TimeQuality), "event.level": string(e.Level)}
	if e.Time != nil {
		f["event.time"] = e.Time.UTC().Format(time.RFC3339Nano)
	}
	for k, v := range map[string]string{"action": e.Action, "original_time": e.OriginalTime, "object": e.Object, "subject": e.Subject} {
		if v != "" {
			f["event."+k] = v
		}
	}
	for k, v := range e.IDs {
		if v != "" {
			f["event.ids."+k] = v
		}
	}
	for i, rule := range b.Rules.Rules {
		if rule.Kind == model.EventRule {
			b.check(i, f, e.ID, e.SourceArtifactID, e)
		}
	}
}

type configuration struct {
	name  string
	flags fields
}

func configurations(a model.Artifact, data []byte) []configuration {
	base := configuration{a.ID, fields{}}
	flag := func(f fields, name string, v *bool) {
		if v != nil {
			f["configuration."+name] = *v
		}
	}
	if a.TypeID == "ctr.inspect" {
		var d struct {
			HostConfig struct {
				Privileged                    *bool
				PidMode, IpcMode, NetworkMode *string
			}
			Info map[string]string
		}
		if json.Unmarshal(data, &d) == nil {
			h := d.HostConfig
			flag(base.flags, "privileged", h.Privileged)
			for name, mode := range map[string]*string{"host_pid": h.PidMode, "host_ipc": h.IpcMode, "host_network": h.NetworkMode} {
				if mode != nil {
					base.flags["configuration."+name] = *mode == "host"
				}
			}
			var cri struct {
				Config struct {
					Linux struct {
						Security struct{ Privileged *bool } `json:"security_context"`
					}
				}
			}
			if json.Unmarshal([]byte(d.Info["info"]), &cri) == nil {
				flag(base.flags, "privileged", cri.Config.Linux.Security.Privileged)
			}
		}
	}
	if a.TypeID == "pod.spec" {
		type container struct {
			Name            string
			SecurityContext struct{ Privileged *bool }
		}
		var pod struct {
			Spec struct {
				HostPID, HostIPC, HostNetwork                   *bool
				Containers, InitContainers, EphemeralContainers []container
			}
		}
		if json.Unmarshal(data, &pod) == nil {
			p := pod.Spec
			var rows []configuration
			for _, list := range [][]container{p.Containers, p.InitContainers, p.EphemeralContainers} {
				for _, c := range list {
					f := fields{}
					flag(f, "host_pid", p.HostPID)
					flag(f, "host_ipc", p.HostIPC)
					flag(f, "host_network", p.HostNetwork)
					flag(f, "privileged", c.SecurityContext.Privileged)
					rows = append(rows, configuration{a.ID + "/" + c.Name, f})
				}
			}
			if len(rows) > 0 {
				return rows
			}
		}
	}
	return []configuration{base}
}

func (b *builder) static(a model.Artifact, data []byte) {
	meta := fields{"artifact.type_id": a.TypeID, "artifact.status": string(a.Status), "artifact.size": float64(a.Size), "artifact.sha256": a.SHA256, "artifact.provenance.source": a.Provenance.Source, "artifact.provenance.representation": a.Provenance.Representation}
	var rows []configuration
	for i, rule := range b.Rules.Rules {
		if rule.Kind != model.StaticRule {
			continue
		}
		if !needsConfig(rule.Condition) {
			b.check(i, meta, a.ID, a.ID, nil)
			continue
		}
		if a.TypeID != "ctr.inspect" && a.TypeID != "pod.spec" {
			continue
		}
		if rows == nil {
			rows = configurations(a, data)
		}
		for _, row := range rows {
			for k, v := range meta {
				row.flags[k] = v
			}
			b.check(i, row.flags, row.name, a.ID, nil)
		}
	}
}
