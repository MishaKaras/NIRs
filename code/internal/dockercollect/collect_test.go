package dockercollect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"nir.local/forensics/internal/integrity"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func inputs(t *testing.T, id string) (model.CollectionDescriptor, model.Catalog, model.Profiles) {
	t.Helper()
	c, err := config.Load[model.Catalog]("../../configs/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.Load[model.Profiles]("../../configs/profiles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return model.CollectionDescriptor{FormatVersion: "1", IncidentTypes: []model.IncidentClass{model.NetworkIncident}, Scope: model.ScopeExpr{Container: &id}, Storage: t.TempDir()}, c, p
}

// Метка снимается у клиента в момент возврата из зависшего Read.
// Несколько задач читают один URL, поэтому различаем их по сроку контекста.
type timedBody struct {
	io.ReadCloser
	ctx    context.Context
	record func(time.Time, time.Time)
}

func (b timedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && errors.Is(b.ctx.Err(), context.DeadlineExceeded) {
		deadline, _ := b.ctx.Deadline()
		b.record(deadline, time.Now())
	}
	return n, err
}

func TestSlowDockerBody(t *testing.T) {
	const partial = `{"Id":"partial`
	type observation struct{ deadline, end time.Time }
	cancelled := make(chan observation, 16)
	id := strings.Repeat("a", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			io.WriteString(w, "[{\"Id\":\""+id+"\"}]")
			return
		}
		io.WriteString(w, partial)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	client := srv.Client()
	transport := client.Transport
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		response, err := transport.RoundTrip(r)
		if err == nil && r.URL.Path == "/containers/"+id+"/json" {
			response.Body = timedBody{response.Body, r.Context(), func(deadline, end time.Time) { cancelled <- observation{deadline, end} }}
		}
		return response, err
	})
	d, c, p := inputs(t, id)
	for i := range c.ArtifactTypes {
		c.ArtifactTypes[i].TimeoutSeconds = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	e := engine{client}
	env, primary, err := discover(ctx, e, d)
	if err != nil {
		t.Fatal(err)
	}
	var finished time.Time
	// Фиксируем возврат штатного исполнителя после сохранения и проверки,
	// до того как координатор получит результат и запустит следующий ранг.
	run := func(ctx context.Context, s *storage.Session, task model.CollectionTask, env model.Environment, a model.ArtifactType) (bool, error) {
		failed, err := execute(ctx, e, s, task, env, a, "test")
		if task.TypeID == "ctr.inspect" {
			finished = time.Now()
		}
		return failed, err
	}
	res, err := collectPlan(ctx, d, c, p, env, primary, DefaultWorkers, map[model.Privilege]bool{model.RuntimeSocket: true}, nil, run)
	if err != nil || res.Failed < 1 {
		t.Fatalf("%+v %v", res, err)
	}
	// Проверяем именно таймаут чтения и переход к следующему рангу.
	file, err := os.Open(filepath.Join(res.Session, "manifest.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	var header model.SessionHeader
	if err = dec.Decode(&header); err != nil {
		t.Fatal(err)
	}
	var failed, next *model.CollectionTask
	var saved *model.Artifact
	for {
		var entry struct{ Payload model.ManifestPayload }
		if err = dec.Decode(&entry); err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if a := entry.Payload.Artifact; a != nil && a.TypeID == "ctr.inspect" {
			saved = a
		}
		task := entry.Payload.Task
		if task == nil {
			continue
		}
		if task.TypeID == "ctr.inspect" && task.Status == model.Failed {
			failed = task
		}
		if task.TypeID == "ctr.logs" && task.Status == model.Collecting {
			next = task
		}
	}
	if failed == nil || failed.Reason != "истёк таймаут задачи" || failed.StartedAt == nil || failed.EndedAt == nil {
		t.Fatalf("не подтверждён таймаут inspect: %+v", failed)
	}
	if saved == nil || failed.ArtifactID == nil || *failed.ArtifactID != saved.ID || saved.Status != model.Failed || saved.Provenance.Consistency == nil || saved.Provenance.Consistency.Status != "incomplete" {
		t.Fatal("нет связи с неполным артефактом")
	}
	raw, err := os.ReadFile(filepath.Join(res.Session, saved.RawRef))
	if err != nil || string(raw) != partial || saved.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(partial))) {
		t.Fatalf("нарушена сохранность фрагмента: %q, %v", raw, err)
	}
	trusted, err := integrity.LoadTrustedRoot(res.Session, res.RootFile)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := integrity.Verify(context.Background(), res.Session, trusted, false)
	if !errors.Is(err, integrity.ErrIncomplete) || errors.Is(err, integrity.ErrArtifacts) || !verified.ManifestOK || !verified.CustodyOK || len(verified.Pending) != 0 || !slices.Contains(verified.IncompleteArtifacts, saved.ID) || verified.Artifacts[saved.ID].Status != model.IntegrityOK {
		t.Fatalf("нарушена проверка сессии: %+v, %v", verified, err)
	}
	deadline := failed.StartedAt.Add(time.Second)
	var at time.Time
	for len(cancelled) > 0 {
		obs := <-cancelled
		if obs.deadline.Equal(deadline) {
			at = obs.end
		}
	}
	// Допуск стендового теста относится только к возврату из Read.
	if at.IsZero() || at.Before(deadline) || at.Sub(deadline) > 100*time.Millisecond {
		t.Fatalf("чтение не прервано в допуске: срок %v, возврат %v", deadline, at)
	}
	if finished.Before(at) {
		t.Fatal("нарушен порядок чтения и завершения задачи")
	}
	t.Logf("чтение %v, завершение сохранения %v, сохранено %d байт, SHA-256 и журнал проверены", at.Sub(*failed.StartedAt), finished.Sub(at), len(raw))
	if os.Geteuid() == 0 {
		if next == nil || next.StartedAt == nil || next.StartedAt.Before(*failed.EndedAt) || next.StartedAt.Before(finished) {
			t.Fatalf("не подтверждён переход к logs: %+v", next)
		}
		t.Logf("после сохранения до следующей задачи %v, всего %v", next.StartedAt.Sub(finished), next.StartedAt.Sub(*failed.StartedAt))
	}
}

// Выполняется на стенде с явно заданным закреплённым образом.
func TestContainerRemovedAfterDiscovery(t *testing.T) {
	image := os.Getenv("NIR_P5_TEST_IMAGE")
	if image == "" {
		t.Skip("нужен стенд Docker")
	}
	out, err := exec.Command("docker", "create", image, "true").Output()
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(out))
	if !fullID.MatchString(id) {
		t.Fatal("некорректный ID временного контейнера")
	}
	removed := false
	defer func() {
		if !removed {
			exec.Command("docker", "rm", id).Run()
		}
	}()
	e := connect("/var/run/docker.sock")
	defer e.client.CloseIdleConnections()
	transport := e.client.Transport
	e.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(r)
		if err == nil && r.URL.Path == "/containers/json" {
			if err := exec.Command("docker", "rm", id).Run(); err != nil {
				resp.Body.Close()
				return nil, err
			}
			removed = true
		}
		return resp, err
	})
	d, c, p := inputs(t, id)
	res, err := collect(context.Background(), e, d, c, p, "test", DefaultWorkers)
	if err != nil || !removed || res.Verified != 1 || res.Failed != 3 {
		t.Fatalf("%+v %v", res, err)
	}
}
