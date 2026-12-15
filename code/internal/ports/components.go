// Package ports задаёт границы шести компонентов одной программы.
// Наличие интерфейса не означает наличия его реализации.
package ports

import (
	"context"
	"io"

	"nir.local/forensics/internal/model"
)

type Coordinator interface {
	Run(context.Context, model.CollectionDescriptor, model.Catalog, model.Profiles) (model.CollectionSession, error)
}
type Collector interface {
	Collect(context.Context, model.CollectionTask, io.Writer) (model.Provenance, error)
}
type Integrity interface {
	Verify(context.Context, string, model.TrustedRoot) (model.VerificationResult, error)
}
type Storage interface {
	Save(context.Context, model.Artifact, io.Reader) (model.Artifact, error)
}
type Analyzer interface {
	Analyze(context.Context, model.CollectionSession, model.RuleSet) (model.AnalysisResult, error)
}
type Reporter interface {
	WriteJSON(context.Context, model.Report, io.Writer) error
	WriteHTML(context.Context, model.Report, io.Writer) error
}
