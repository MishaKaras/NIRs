// Package report формирует два представления одного проверенного отчёта.
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

func Save(ctx context.Context, s *storage.Session, a model.AnalysisResult, ref model.ReportReference) (model.ReportReference, model.ReportReference, error) {
	var empty model.ReportReference
	r, catalog, err := s.ReportBase(ctx)
	if err != nil {
		return empty, empty, err
	}
	r.Analysis = ref
	r.Timeline = a.Events
	r.Findings = a.Findings
	r.Rules = a.Rules
	r.Evaluations = a.Evaluations
	r.Limitations = append(r.Limitations, a.Limitations...)
	r.Limitations = append(r.Limitations, "Совпадение с правилом само по себе не подтверждает инцидент. Пропуски сбора и разбора ограничивают проверку.")
	if err = validate(r, a.Inputs); err != nil {
		return empty, empty, err
	}
	metrics(&r, catalog)
	var j, h bytes.Buffer
	w := Writer{}
	if err = w.WriteJSON(ctx, r, &j); err != nil {
		return empty, empty, err
	}
	if err = w.WriteHTML(ctx, r, &h); err != nil {
		return empty, empty, err
	}
	return s.SaveReports(ctx, &j, &h)
}

func validate(r model.Report, inputs map[string]string) error {
	valid := map[string]string{}
	for _, a := range r.Artifacts {
		if a.Status != model.Failed && a.Integrity.Status == model.IntegrityOK {
			valid[a.ID] = a.SHA256
		}
	}
	if len(valid) != len(inputs) {
		return fmt.Errorf("состав проверенных исходников изменился")
	}
	for id, hash := range inputs {
		if valid[id] != hash {
			return fmt.Errorf("изменился исходник %s", id)
		}
	}
	events := map[string]string{}
	for _, e := range r.Timeline {
		if e.ID == "" || events[e.ID] != "" || valid[e.SourceArtifactID] == "" || e.Time == nil || e.Time.Location() != time.UTC || e.TimeQuality == "" || e.Attribution.Validate() != nil {
			return fmt.Errorf("некорректное событие %s", e.ID)
		}
		events[e.ID] = e.SourceArtifactID
	}
	kinds := map[string]model.RuleKind{}
	for _, rule := range r.Rules.Rules {
		kinds[rule.ID] = rule.Kind
	}
	for _, f := range r.Findings {
		kind := kinds[f.RuleID]
		if len(f.SourceArtifacts) != 1 || valid[f.SourceArtifacts[0]] == "" || len(f.Evidence) == 0 || kind == "" {
			return fmt.Errorf("нет основания находки %s", f.ID)
		}
		if kind == model.EventRule && (len(f.EventIDs) != 1 || events[f.EventIDs[0]] != f.SourceArtifacts[0]) {
			return fmt.Errorf("событие находки %s не прослеживается", f.ID)
		}
	}
	return nil
}

func metrics(r *model.Report, c model.Catalog) {
	levels := map[string]model.Level{}
	r.CoverageByLevel = map[model.Level]model.Ratio{}
	r.CoverageByReason = map[string]uint64{}
	for _, a := range c.ArtifactTypes {
		levels[a.ID] = a.Level
		r.CoverageByLevel[a.Level] = model.Ratio{}
	}
	verified := map[string]bool{}
	for _, a := range r.Artifacts {
		verified[a.ID] = a.Status != model.Failed && a.Integrity.Status == model.IntegrityOK
	}
	var good, eligible, unique uint64
	for _, task := range r.Tasks {
		level := levels[task.TypeID]
		count := r.CoverageByLevel[level]
		count.Denominator++
		if task.ArtifactID != nil && verified[*task.ArtifactID] && task.Status != model.Failed && task.Status != model.Skipped {
			count.Numerator++
			good++
		} else {
			reason := task.Reason
			if reason == "" {
				reason = "нет проверенного результата"
			}
			r.CoverageByReason[string(task.Status)+" · "+reason]++
		}
		r.CoverageByLevel[level], _ = model.NewRatio(count.Numerator, count.Denominator)
	}
	for _, e := range r.Timeline {
		if e.Level == model.HostLevel || e.Level == model.ContainerLevel {
			eligible++
			if e.Attribution.Status == model.UniqueAttribution {
				unique++
			}
		}
	}
	r.Coverage, _ = model.NewRatio(good, uint64(len(r.Tasks)))
	r.Attribution, _ = model.NewRatio(unique, eligible)
}

type Writer struct{}

func (Writer) WriteJSON(ctx context.Context, r model.Report, w io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(r)
}
