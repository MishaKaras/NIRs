package analysis

import (
	"fmt"
	"testing"
	"time"
)

func TestPodIntervals(t *testing.T) {
	ns := "ns"
	h := podHistory{}
	observe := func(uid string, start, end int) {
		a := fixture("pod.spec")
		a.ID = "spec-" + uid
		a.Object.ID = uid
		a.Object.Namespace = &ns
		a.StartedAt = time.Date(2026, 1, 1, 0, 0, end, 0, time.UTC)
		h.observe(a, []byte(fmt.Sprintf(`{"kind":"Pod","metadata":{"uid":"%s","name":"same","namespace":"ns","creationTimestamp":"2026-01-01T00:00:%02dZ"}}`, uid, start)))
	}
	observe("old", 0, 10)
	observe("new", 12, 25)
	observe("other", 20, 30)
	for _, tc := range []struct {
		ns             string
		request, stage int
		explicit, want string
	}{
		{"ns", 1, 2, "", "old"}, {"ns", 10, 11, "", ""}, {"ns", 12, 12, "", ""},
		{"ns", 14, 15, "", "new"}, {"ns", 21, 22, "", ""}, {"ns", 25, 26, "", "other"},
		{"ns", 9, 10, "", ""}, {"ns", 9, 14, "", ""}, {"ns", 16, 15, "", ""},
		{"foreign", 14, 15, "", ""}, {"ns", 14, 15, "direct", "direct"},
	} {
		b := newBuilder()
		s := source{builder: b, a: fixture("k8s.audit")}
		line := fmt.Sprintf(`{"requestReceivedTimestamp":"2026-01-01T00:00:%02dZ","stageTimestamp":"2026-01-01T00:00:%02dZ","verb":"create","objectRef":{"resource":"pods","subresource":"exec","name":"same","namespace":"%s","uid":"%s"}}`, tc.request, tc.stage, tc.ns, tc.explicit)
		if err := s.lines("audit", []byte(line)); err != nil || len(b.Events) != 1 {
			t.Fatal(err)
		}
		e := &b.Events[0]
		b.resolvePod(h, s.a, e)
		if e.IDs["pod_uid"] != tc.want || e.Attribution.Status != "unresolved" {
			t.Errorf("%+v: %v", tc, e.IDs)
		}
		if tc.request == 21 && string(e.Attributes["pod_resolution"]) != `"ambiguous"` {
			t.Fatal("пересечение интервалов не отмечено")
		}
		if tc.want != "" && tc.explicit == "" && e.Attributes["pod_evidence"] == nil {
			t.Fatal("нет основания")
		}
	}
}
