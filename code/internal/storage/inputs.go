package storage

import (
	"context"
	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
	"sort"
)

// AnalysisInputs выдаёт метаданные в стабильном порядке. Байты доступны через CopyVerified.
func (s *Session) AnalysisInputs(ctx context.Context) ([]model.Artifact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable("analysis"); err != nil {
		return nil, err
	}
	result, doc, err := integrity.VerifyAt(ctx, s.root, s.rootValue(), false)
	if !integrity.AnalysisAllowed(result, err) {
		return nil, err
	}
	list := make([]model.Artifact, 0, len(doc.Artifacts))
	for id, a := range doc.Artifacts {
		a.Integrity = result.Artifacts[id]
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list, nil
}

// ReportBase фиксирует состояние непосредственно перед выпуском отчёта.
func (s *Session) ReportBase(ctx context.Context) (model.Report, model.Catalog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var r model.Report
	if err := s.writable("analysis"); err != nil {
		return r, model.Catalog{}, err
	}
	v, d, err := integrity.VerifyAt(ctx, s.root, s.rootValue(), false)
	if !integrity.AnalysisAllowed(v, err) {
		return r, model.Catalog{}, err
	}
	h := d.Header
	r = model.Report{FormatVersion: model.FormatVersion, SessionID: h.SessionID, Descriptor: h.Descriptor, Environment: h.Environment, ExcludedTypes: h.ExcludedTypes, Custody: d.Custody, CollectionRoot: s.collectionRoot, AnalysisRoot: &d.Root, VerifiedRoot: v.VerifiedRoot, Limitations: v.Limitations, Artifacts: []model.Artifact{}, Tasks: []model.CollectionTask{}}
	for id, a := range d.Artifacts {
		a.Integrity = v.Artifacts[id]
		r.Artifacts = append(r.Artifacts, a)
	}
	for _, t := range d.Tasks {
		r.Tasks = append(r.Tasks, t)
	}
	sort.Slice(r.Artifacts, func(i, j int) bool { return r.Artifacts[i].ID < r.Artifacts[j].ID })
	sort.Slice(r.Tasks, func(i, j int) bool { return r.Tasks[i].ID < r.Tasks[j].ID })
	return r, h.Catalog, nil
}
