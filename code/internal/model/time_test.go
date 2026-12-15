package model

import (
	"math"
	"testing"
)

func TestTimeReferenceIsExplicitAndFinite(t *testing.T) {
	number := func(v float64) *float64 { return &v }
	for _, r := range []TimeReference{{}, {Reference: "UTC"}, {Reference: "UTC", Method: "измерено", OffsetSeconds: number(math.Inf(1))}, {Reference: "UTC", Method: "измерено", UncertaintySeconds: number(-1)}, {Reference: "UTC", Method: "измерено", UncertaintySeconds: number(math.NaN())}} {
		if err := r.Validate(); err == nil {
			t.Fatal("некорректная оценка времени принята")
		}
	}
	for _, r := range []TimeReference{{Reference: "UTC узла", Method: "не измерено"}, {Reference: "UTC Windows", Method: "SSH", OffsetSeconds: number(-2), UncertaintySeconds: number(1)}} {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}
