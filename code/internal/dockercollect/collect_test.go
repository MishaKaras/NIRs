package dockercollect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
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

func TestSlowDockerBody(t *testing.T) {
	type observation struct{ begin, end time.Time }
	cancelled := make(chan observation, 16)
	id := strings.Repeat("a", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			io.WriteString(w, "[{\"Id\":\""+id+"\"}]")
			return
		}
		begin := time.Now()
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		if strings.HasSuffix(r.URL.Path, "/json") {
			select {
			case cancelled <- observation{begin, time.Now()}:
			default:
			}
		}
	}))
	defer srv.Close()
	client := srv.Client()
	transport := client.Transport
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		return transport.RoundTrip(r)
	})
	d, c, p := inputs(t, id)
	for i := range c.ArtifactTypes {
		c.ArtifactTypes[i].TimeoutSeconds = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := collect(ctx, engine{client}, d, c, p, "test", DefaultWorkers)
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
	for {
		var entry struct{ Payload model.ManifestPayload }
		if err = dec.Decode(&entry); err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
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
	// Другие задачи также запрашивают /json. Выбираем по началу запроса
	// внутри интервала inspect, даже если сервер увидел отмену позже.
	wait := time.After(time.Second)
	var at time.Time
	for at.IsZero() {
		select {
		case obs := <-cancelled:
			if !obs.begin.Before(*failed.StartedAt) && !obs.begin.After(*failed.EndedAt) {
				at = obs.end
			}
		case <-wait:
			t.Fatal("нет подтверждения отмены HTTP для inspect")
		}
	}
	t.Logf("от начала inspect до отмены HTTP %v, конец записи артефакта относительно отмены %v", at.Sub(*failed.StartedAt), failed.EndedAt.Sub(at))
	// Допуск для записи и синхронизации манифеста на ВМ.
	if elapsed := failed.EndedAt.Sub(*failed.StartedAt); elapsed < time.Second || elapsed > 2*time.Second {
		t.Fatalf("задача с таймаутом 1 с завершилась за %v", elapsed)
	}
	if os.Geteuid() == 0 {
		if next == nil || next.StartedAt == nil || next.StartedAt.Before(*failed.EndedAt) || next.StartedAt.Sub(*failed.EndedAt) > time.Second {
			t.Fatalf("следующая задача не запущена вовремя: %+v", next)
		}
		t.Logf("inspect завершён за %v, до запуска logs прошло %v", failed.EndedAt.Sub(*failed.StartedAt), next.StartedAt.Sub(*failed.EndedAt))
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
