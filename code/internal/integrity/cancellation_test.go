package integrity

import (
	"context"
	"errors"
	"testing"

	"nir.local/forensics/internal/model"
)

func TestCanceledVerificationNeverAllowsAnalysis(t *testing.T) {
	result := model.VerificationResult{ManifestOK: true, CustodyOK: true, Scope: "full"}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, errors.Join(ErrArtifacts, context.Canceled), errors.Join(ErrIncomplete, context.DeadlineExceeded)} {
		if AnalysisAllowed(result, err) {
			t.Fatal("прерванная проверка разрешила анализ")
		}
	}
	if !AnalysisAllowed(result, ErrArtifacts) {
		t.Fatal("повреждение отдельного исходника блокирует всю сессию")
	}
}
