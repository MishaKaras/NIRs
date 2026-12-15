// Package analysis строит производные события из проверенной сессии.
package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"nir.local/forensics/internal/config"
	"sort"
	"time"

	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

const maxBytes = 128 << 20
const maxEvents = 50000

type builder struct {
	model.AnalysisResult
	vertices   map[string]bool
	containers map[string]bool
}

func newBuilder() *builder {
	return &builder{AnalysisResult: model.AnalysisResult{Events: []model.Event{}, Limitations: []string{
		"Равные метки и интервалы с пересекающейся погрешностью не устанавливают причинный порядок. Неизвестные поправки не применялись.",
		"Имя пода учитывается в подтверждённом интервале на часах одного узла. IP сам по себе не подтверждает принадлежность. Снимок процессов относится только к моменту наблюдения.",
	}}, vertices: map[string]bool{}, containers: map[string]bool{}}
}

// Run не публикует результат, если повторная проверка при чтении не прошла.
func Run(ctx context.Context, s *storage.Session, rules model.RuleSet) (model.AnalysisResult, error) {
	var empty model.AnalysisResult
	if err := config.ValidateRules(rules); err != nil {
		return empty, err
	}
	list, err := s.AnalysisInputs(ctx)
	if err != nil {
		return empty, err
	}
	b := newBuilder()
	pods := make(podHistory)
	audits := map[string]model.Artifact{}
	b.Inputs = map[string]string{}
	b.Rules = rules
	b.Findings = []model.Finding{}
	for _, rule := range rules.Rules {
		b.Evaluations = append(b.Evaluations, model.Evaluation{RuleID: rule.ID})
	}
	for _, a := range list {
		if a.Integrity.Status != model.IntegrityOK || a.Status == model.Failed {
			continue
		}
		if a.TypeID == "ctr.inspect" || a.TypeID == "ctr.logs" {
			b.containers[a.Object.ID] = true
		}
		b.Inputs[a.ID] = a.SHA256
	}
	for _, a := range list {
		if a.Integrity.Status != model.IntegrityOK || a.Status == model.Failed {
			b.note(a, "исключён по результатам проверки или сбоя сбора")
			continue
		}
		switch a.TypeID {
		case "host.proc", "host.audit", "ctr.logs", "net.dns", "k8s.events", "k8s.audit", "ctr.inspect", "ctr.net", "pod.spec":
		default:
			b.static(a, nil)
			continue
		}
		if len(b.Events) >= maxEvents && a.TypeID != "pod.spec" && a.TypeID != "ctr.inspect" {
			b.note(a, "достигнут предел событий")
			b.static(a, nil)
			continue
		}
		if a.Size > maxBytes {
			b.note(a, "превышен предел 128 МиБ")
			b.static(a, nil)
			continue
		}
		var buf bytes.Buffer
		if err := s.CopyVerified(ctx, a.ID, &buf); err != nil {
			return empty, err
		}
		b.static(a, buf.Bytes())
		if a.TypeID == "pod.spec" {
			pods.observe(a, buf.Bytes())
			continue
		}
		if a.TypeID == "k8s.audit" {
			audits[a.ID] = a
		}
		if len(b.Events) >= maxEvents {
			b.note(a, "достигнут предел событий")
			continue
		}
		if err := b.parse(a, buf.Bytes()); err != nil {
			b.note(a, err.Error())
		}
	}
	b.order()
	for i := range b.Events {
		e := &b.Events[i]
		if a, ok := audits[e.SourceArtifactID]; ok {
			b.resolvePod(pods, a, e)
		}
		b.event(e)
	}
	for _, ev := range b.Evaluations {
		if ev.Matches+ev.Negative+ev.Unknown == 0 {
			b.Limitations = append(b.Limitations, ev.RuleID+": нет подходящих проверенных данных, результат неизвестен")
		}
	}
	return b.AnalysisResult, ctx.Err()
}

func (b *builder) note(a model.Artifact, msg string) {
	b.Limitations = append(b.Limitations, a.TypeID+" "+a.ID+": "+msg)
}

func (b *builder) order() {
	sort.SliceStable(b.Events, func(i, j int) bool {
		x, y := b.Events[i], b.Events[j]
		if !x.Time.Equal(*y.Time) {
			return x.Time.Before(*y.Time)
		}
		if x.TimeQuality != y.TimeQuality {
			return x.TimeQuality < y.TimeQuality
		}
		if x.SourceArtifactID != y.SourceArtifactID {
			return x.SourceArtifactID < y.SourceArtifactID
		}
		return x.SourcePosition.ByteOffset < y.SourcePosition.ByteOffset
	})
}

func (b *builder) link(a model.Artifact, kind model.RelationKind, from, to model.ObjectRef, t *time.Time) {
	for _, v := range []model.ObjectRef{from, to} {
		key := v.Key()
		if !b.vertices[key] {
			b.vertices[key] = true
			b.Graph.Vertices = append(b.Graph.Vertices, v)
		}
	}
	b.Graph.Relations = append(b.Graph.Relations, model.BindingFact{Kind: kind, From: from, To: to, SourceArtifactID: a.ID, ValidFrom: t, ValidTo: t})
}

func ref(a model.Artifact, k model.ObjectKind, id string) model.ObjectRef {
	return model.ObjectRef{Kind: k, ID: id, NodeID: a.Object.NodeID}
}

func attribute(ids []string) model.Attribution {
	seen := map[string]bool{}
	r := model.Attribution{Candidates: []string{}}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			r.Candidates = append(r.Candidates, id)
		}
	}
	sort.Strings(r.Candidates)
	switch len(r.Candidates) {
	case 0:
		r.Status = model.UnresolvedAttribution
		r.Reasons = []string{"нет допустимой связи с контейнером"}
	case 1:
		r.Status = model.UniqueAttribution
		r.ContainerID = &r.Candidates[0]
		r.Reasons = []string{"единственный кандидат по связям графа"}
	default:
		r.Status = model.AmbiguousAttribution
		r.Reasons = []string{"противоречивые основания"}
	}
	return r
}

type record struct {
	pos                          model.SourcePosition
	raw, action, subject, object string
	level                        model.Level
	quality                      model.TimeQuality
	ids                          map[string]string
	attrs                        map[string]any
	candidates                   []string
}

func (b *builder) add(a model.Artifact, r record) error {
	if len(b.Events) >= maxEvents {
		return fmt.Errorf("достигнут предел событий %d", maxEvents)
	}
	t, err := time.Parse(time.RFC3339Nano, r.raw)
	if a.TypeID == "host.audit" {
		t, err = auditTime(r.raw)
	}
	if err != nil {
		return fmt.Errorf("некорректное время")
	}
	t = t.UTC()
	clock := a.Provenance.TimeReference
	if off := clock.OffsetSeconds; off != nil {
		if *off > 9e9 || *off < -9e9 {
			return fmt.Errorf("смещение вне диапазона")
		}
		t = t.Add(-time.Duration(*off * 1e9))
	}
	if t.Year() < 0 || t.Year() > 9999 {
		return fmt.Errorf("время вне диапазона")
	}
	if r.quality == "" {
		r.quality = model.ExactTime
	}
	if r.ids == nil {
		r.ids = map[string]string{}
	}
	r.ids["node_id"] = a.Object.NodeID
	e := model.Event{ID: fmt.Sprintf("%s-%d", a.ID, r.pos.ByteOffset), SourceArtifactID: a.ID, SourcePosition: r.pos, OriginalTime: r.raw, Time: &t, TimeQuality: r.quality, Level: r.level, Action: r.action, Subject: r.subject, Object: r.object, IDs: r.ids, Attributes: map[string]json.RawMessage{}, Attribution: attribute(r.candidates)}
	if id := e.Attribution.ContainerID; id != nil {
		e.IDs["container_id"] = *id
		if *id == a.Object.ID {
			c := a.Provenance.Context
			if c.ImageDigest.Value != nil {
				e.IDs["image_digest"] = *c.ImageDigest.Value
			}
			if c.Namespace.Value != nil {
				e.IDs["namespace"] = *c.Namespace.Value
			}
		}
	}
	e.Attributes["time_reference"], _ = json.Marshal(clock)
	for k, v := range r.attrs {
		e.Attributes[k], _ = json.Marshal(v)
	}
	b.Events = append(b.Events, e)
	event := ref(a, model.EventObject, e.ID)
	b.link(a, model.EventNode, event, ref(a, model.NodeObject, a.Object.NodeID), &t)
	if uid := r.ids["pod_uid"]; uid != "" {
		b.link(a, model.EventPod, event, ref(a, model.PodObject, uid), &t)
	}
	if p := r.ids["process"]; p != "" {
		b.link(a, model.EventProcess, event, ref(a, model.ProcessObject, p), &t)
	}
	for _, id := range e.Attribution.Candidates {
		if r.ids["process"] == "" {
			b.link(a, model.EventContainer, event, ref(a, model.ContainerObject, id), &t)
		}
	}
	return nil
}
