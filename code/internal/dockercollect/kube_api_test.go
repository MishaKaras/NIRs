package dockercollect

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
	"nir.local/forensics/internal/model"
)

func TestReusedPodNameAfterRestore(t *testing.T) {
	valid := map[string]podIdentity{"old": {"u1", "fixture", "ns"}, "current": {"u2", "fixture", "ns"}}
	sandboxes := []*cri.PodSandbox{{Id: "old", State: cri.PodSandboxState_SANDBOX_NOTREADY}, {Id: "current", State: cri.PodSandboxState_SANDBOX_READY}}
	pods := readyPods(sandboxes, valid)
	if len(pods) != 1 || pods[0].UID != "u2" {
		t.Fatal(pods)
	}
	labels := map[string]string{"io.kubernetes.pod.uid": "u1", "io.kubernetes.pod.name": "fixture", "io.kubernetes.pod.namespace": "ns"}
	if !containerMatchesPod(labels, valid["old"]) || containerMatchesPod(labels, pods[0]) {
		t.Fatal("утрачена связь с прежним UID")
	}
	sandboxes[0].State = cri.PodSandboxState_SANDBOX_READY
	if len(readyPods(sandboxes, valid)) != 2 {
		t.Fatal("скрыта неоднозначность")
	}
}

func TestSecretMetadataWithoutFallback(t *testing.T) {
	for _, example := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"metadata", 200, `{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1","metadata":{},"items":[{"metadata":{"name":"fixture"}}]}`, nil},
		{"unsupported", 406, `{}`, errors.ErrUnsupported},
		{"wrong_representation", 200, `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[{"data":{"x":"synthetic"}}]}`, errors.ErrUnsupported},
		{"nested_full_object", 200, `{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1","metadata":{},"items":[{"metadata":{},"data":{"x":"synthetic"}}]}`, errors.ErrUnsupported},
	} {
		t.Run(example.name, func(t *testing.T) {
			requests := make(chan string, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.Header.Get("Accept")
				w.WriteHeader(example.status)
				io.WriteString(w, example.body)
			}))
			defer srv.Close()
			api := kubeAPI{client: srv.Client(), host: srv.URL}
			saved := 0
			err := api.pages(context.Background(), "/api/v1/namespaces/test/secrets", metadataList, url.Values{}, func(_ int, _ []byte) error { saved++; return nil })
			if !errors.Is(err, example.want) || len(requests) != 1 || <-requests != metadataList || saved != boolCount(example.want == nil) {
				t.Fatalf("ошибка %v, сохранено %d", err, saved)
			}
		})
	}
}
func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestLogRotationNamesK3s(t *testing.T) {
	if !criRotation("0.log", "0.log.20261213-110401.gz") || criRotation("0.log", "1.log.20261213-110401") {
		t.Fatal("ошибка отбора ротации CRI")
	}
	if !kubeAuditRotation("audit.log", "audit-2026-12-13T11-04-01.200.log.gz") || kubeAuditRotation("audit.log", "other.log") {
		t.Fatal("ошибка отбора ротации аудита Kubernetes")
	}
}

func TestArchiveKubeAuditRotation(t *testing.T) {
	dir := t.TempDir()
	current := "audit.log"
	backup := "audit-2026-12-13T11-04-01.200.log"
	expected := map[string]string{current: "current audit record\n", backup: "previous audit record\n"}
	for name, data := range expected {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	obs := model.Consistency{Changes: map[string]int{}}
	if err := archiveLogSet(context.Background(), filepath.Join(dir, current), &out, &obs, kubeAuditRotation); err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(&out)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(reader)
		if err != nil || string(raw) != expected[header.Name] {
			t.Fatalf("байты ротации %s не совпали", header.Name)
		}
		delete(expected, header.Name)
	}
	if len(expected) != 0 {
		t.Fatal("файл аудита пропущен")
	}
}
