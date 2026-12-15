package analysis

import (
	"bytes"
	"encoding/json"
	"nir.local/forensics/internal/model"
	"strings"
	"testing"
	"time"
)

func fixture(kind string) model.Artifact {
	a := model.Artifact{ID: kind, TypeID: kind, Object: model.ObjectRef{NodeID: "node", ID: "c1"}, EndedAt: time.Unix(1700000002, 0)}
	a.Provenance.Context.BootID = "boot"
	return a
}

func TestPIDReuseAndAudit(t *testing.T) {
	b := newBuilder()
	id := strings.Repeat("a", 64)
	b.containers[id] = true
	var input bytes.Buffer
	for i, ticks := range []string{"12", "43", "55"} {
		stat := "42 (test ) task) S " + strings.Repeat("0 ", 18) + ticks
		json.NewEncoder(&input).Encode(map[string]any{"identity_verified": i != 2, "pid": 42, "stat": []byte(stat), "cgroup": []byte("0::/docker-" + id + ".scope\n")})
	}
	before := bytes.Clone(input.Bytes())
	if err := b.parse(fixture("host.proc"), input.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, input.Bytes()) || len(b.Events) != 2 || b.Events[0].IDs["process"] == b.Events[1].IDs["process"] || b.Events[0].Attribution.Status != "unique" {
		t.Fatal("проверка экземпляров PID")
	}
	s := source{builder: b, a: fixture("host.audit"), groups: map[string]*execution{}}
	s.lines("audit.log.1", []byte(`type=SYSCALL msg=audit(1700000000.123:10): arch=c000003e syscall=59 success=yes pid=42 exe="/bin/test" key="nir_exec"`))
	s.lines("audit.log", []byte("type=EXECVE msg=audit(1700000000.123:10): argc=1\ntype=EXECVE msg=audit(1700000001.123:10): argc=2\n"))
	if err := s.executions(); err != nil {
		t.Fatal(err)
	}
	b.order()
	e := b.Events[0]
	if len(b.Events) != 3 || e.Action != "execve" || e.IDs["pid"] != "42" || e.Attribution.Status != "unresolved" || e.Time.Nanosecond() != 123000000 {
		t.Fatal(e)
	}
}

func TestLogsAndClock(t *testing.T) {
	for _, cri := range []bool{true, false} {
		b := newBuilder()
		a := fixture("ctr.logs")
		offset := 1.5
		a.Provenance.TimeReference.OffsetSeconds = &offset
		line := `{"log":"test","stream":"stdout","time":"2026-01-02T03:00:02+03:00"}`
		if cri {
			a.Provenance.Representation = "CRI"
			line = "2026-01-02T03:00:02+03:00 stdout F test"
		}
		other := "c2"
		a.Provenance.Context.ContainerID.Value = &other
		s := source{builder: b, a: a}
		if err := s.lines("rot", []byte("bad\n"+line+"\n"+line)); err != nil {
			t.Fatal(err)
		}
		if len(b.Events) != 2 || s.skipped != 1 {
			t.Fatal("состав записей")
		}
		b.Events[0], b.Events[1] = b.Events[1], b.Events[0]
		b.order()
		e := b.Events[0]
		if e.Time.Format(time.RFC3339Nano) != "2026-01-02T00:00:00.5Z" || e.SourcePosition.ByteOffset != 4 || *e.SourcePosition.Line != 2 || e.Attribution.Status != "ambiguous" || e.Attribution.Validate() != nil {
			t.Fatal(e)
		}
	}
}

func TestPodAndDNS(t *testing.T) {
	b := newBuilder()
	s := source{builder: b, a: fixture("k8s.audit")}
	for _, uid := range []string{"u1", "u2", ""} {
		s.lines("audit.log", []byte(`{"stageTimestamp":"2026-01-01T00:00:00Z","verb":"create","objectRef":{"resource":"pods","subresource":"exec","name":"same","uid":"`+uid+`"}}`))
	}
	s.a = fixture("net.dns")
	s.lines("dns", []byte(`2026-01-01T00:00:00Z stdout F [INFO] 10.1.2.3:1234 - 42 "A IN example.org. udp 32 false 512" NOERROR`))
	if len(b.Events) != 4 || b.Events[0].Action != "pods/exec" || b.Events[1].IDs["pod_uid"] != "u2" || b.Events[2].IDs["pod_uid"] != "" || b.Events[3].Object != "example.org." {
		t.Fatal(b.Events)
	}
	for _, e := range b.Events {
		if e.Attribution.Status != "unresolved" {
			t.Fatal(e)
		}
	}
}
