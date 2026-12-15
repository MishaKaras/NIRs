package dockercollect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"nir.local/forensics/internal/coordinator"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

type container struct {
	ID      string
	Names   []string
	ImageID string
}

func matches(c container, s string) bool {
	if c.ID == s {
		return true
	}
	for _, n := range c.Names {
		if strings.TrimPrefix(n, "/") == s {
			return true
		}
	}
	return false
}

func discover(ctx context.Context, e engine, d model.CollectionDescriptor) (model.Environment, *model.ObjectRef, error) {
	var env model.Environment
	node, err := os.Hostname()
	if err != nil {
		return env, nil, err
	}
	scope := d.Scope
	if (scope.Node == nil && scope.Container == nil) || (scope.Node != nil && *scope.Node != node) {
		return env, nil, fmt.Errorf("область вне локального узла Docker")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return env, nil, err
	}
	env = model.Environment{Platform: model.Docker, NodeID: node, BootID: strings.TrimSpace(string(boot)), TimeReference: model.TimeReference{Reference: "UTC исследуемого узла", Method: "смещение и погрешность не измерялись"}}
	env.Objects = append(env.Objects, model.ObjectRef{Kind: model.NodeObject, ID: node, NodeID: node})
	var containers []container
	if err = e.decode(ctx, "/containers/json?all=1", &containers); err != nil {
		return env, nil, err
	}
	env.Capabilities = []model.CapabilityObservation{{Capability: model.DockerAPI, Available: true, Reason: "получен список контейнеров"}}
	images := map[string]bool{}
	var primary *model.ObjectRef
	found := false
	for _, c := range containers {
		if scope.Container != nil && !matches(c, *scope.Container) {
			continue
		}
		if !fullID.MatchString(c.ID) {
			return env, nil, fmt.Errorf("неверный ID в ответе Docker")
		}
		found = true
		obj := model.ObjectRef{Kind: model.ContainerObject, ID: c.ID, NodeID: node}
		env.Objects = append(env.Objects, obj)
		if scope.Container != nil || (scope.Primary != nil && scope.Primary.Container != nil && matches(c, *scope.Primary.Container)) {
			primary = &obj
		}
		if c.ImageID != "" && !images[c.ImageID] {
			images[c.ImageID] = true
			env.Objects = append(env.Objects, model.ObjectRef{Kind: model.ImageObject, ID: c.ImageID, NodeID: node})
		}
	}
	if scope.Container != nil && !found || scope.Primary != nil && (primary == nil || scope.Primary.Container == nil) {
		return env, nil, fmt.Errorf("цель отсутствует в разрешённой области")
	}
	return env, primary, nil
}

const DefaultWorkers = 2

type Receipt struct {
	Workers                   int    `json:"workers"`
	Session                   string `json:"session"`
	RootFile                  string `json:"root_file"`
	Verified, Skipped, Failed int
}

func Collect(ctx context.Context, d model.CollectionDescriptor, c model.Catalog, p model.Profiles, version string) (Receipt, error) {
	return CollectWithWorkers(ctx, d, c, p, version, DefaultWorkers)
}

func CollectWithWorkers(ctx context.Context, d model.CollectionDescriptor, c model.Catalog, p model.Profiles, version string, workers int) (Receipt, error) {
	var result Receipt
	if d.Access.DockerSocket != "" && (d.Access.ContainerdSocket != "" || d.Access.Kubeconfig != "") {
		return result, fmt.Errorf("укажите доступ к одной платформе")
	}
	if d.Access.ContainerdSocket != "" || d.Access.Kubeconfig != "" {
		return collectK3s(ctx, d, c, p, version, workers)
	}
	if d.Access.DockerSocket == "" {
		return result, fmt.Errorf("для сбора нужен локальный сокет Docker")
	}
	e := connect(d.Access.DockerSocket)
	defer e.client.CloseIdleConnections()
	return collect(ctx, e, d, c, p, version, workers)
}

func collect(ctx context.Context, e engine, d model.CollectionDescriptor, c model.Catalog, p model.Profiles, version string, workers int) (Receipt, error) {
	result := Receipt{Workers: workers}
	if workers < 1 || workers > 4 {
		return result, fmt.Errorf("число исполнителей должно быть от 1 до 4")
	}
	discovery, cancel := context.WithTimeout(ctx, 15*time.Second)
	env, primary, err := discover(discovery, e, d)
	cancel()
	if err != nil {
		return result, err
	}
	return collectPlan(ctx, d, c, p, env, primary, workers, map[model.Privilege]bool{model.RuntimeSocket: true}, nil, func(ctx context.Context, s *storage.Session, t model.CollectionTask, env model.Environment, a model.ArtifactType) (bool, error) {
		return execute(ctx, e, s, t, env, a, version)
	})
}

type taskRunner func(context.Context, *storage.Session, model.CollectionTask, model.Environment, model.ArtifactType) (bool, error)

func collectPlan(ctx context.Context, d model.CollectionDescriptor, c model.Catalog, p model.Profiles, env model.Environment, primary *model.ObjectRef, workers int, priv map[model.Privilege]bool, preflight func(context.Context, model.CollectionTask) string, run taskRunner) (Receipt, error) {
	result := Receipt{Workers: workers}
	if workers < 1 || workers > 4 {
		return result, fmt.Errorf("число исполнителей должно быть от 1 до 4")
	}
	types := coordinator.SelectTypes(d, c, p)
	plan, err := coordinator.BuildTasks(types, env.Objects, primary, env.Platform)
	if err != nil {
		return result, err
	}
	caps := map[model.Capability]bool{}
	for _, observation := range env.Capabilities {
		caps[observation.Capability] = observation.Available
	}
	priv[model.Root] = os.Geteuid() == 0
	for _, task := range plan.Tasks {
		switch task.TypeID {
		case "host.audit":
			if _, checked := caps[model.Auditd]; checked {
				continue
			}
			probe, stop := context.WithTimeout(ctx, 3*time.Second)
			observation := auditCapability(probe, auditPath)
			stop()
			caps[model.Auditd] = observation.Available
			env.Capabilities = append(env.Capabilities, observation)
		case "img.registry":
			if _, checked := caps[model.Registry]; checked {
				continue
			}
			observation := registryCapability(ctx)
			caps[model.Registry] = observation.Available
			env.Capabilities = append(env.Capabilities, observation)
		}
	}
	header := model.SessionHeader{Workers: workers, FormatVersion: model.FormatVersion, Descriptor: d.Public(), Catalog: c, Profiles: p, Environment: env, ExcludedTypes: plan.ExcludedTypes}
	s, err := storage.Create(d.Storage, header, "nirctl")
	if err != nil {
		return result, err
	}
	defer s.Close()
	result.Session = s.Path()
	result.RootFile = s.Path() + ".root.json"
	catalog := map[string]model.ArtifactType{}
	for _, a := range types {
		catalog[a.ID] = a
	}
	for _, t := range plan.Tasks {
		if err = s.AppendTask(ctx, t); err != nil {
			return result, err
		}
	}
	pending := make([]model.CollectionTask, 0, len(plan.Tasks))
	for _, t := range plan.Tasks {
		a := catalog[t.TypeID]
		if !coordinator.RequirementsMet(a, caps, priv) {
			t.Reason = "предусловия источника не выполнены"
			for _, right := range a.Privileges {
				if !priv[right] {
					t.MissingPrivileges = append(t.MissingPrivileges, right)
				}
			}
			for _, alt := range a.Alternatives {
				if env.Platform == model.K3s && slices.Contains(alt.Capabilities, model.DockerAPI) || env.Platform == model.Docker && slices.Contains(alt.Capabilities, model.CRI) {
					continue
				}
				for _, right := range alt.Privileges {
					if !priv[right] && !slices.Contains(t.MissingPrivileges, right) {
						t.MissingPrivileges = append(t.MissingPrivileges, right)
					}
				}
				for _, capability := range alt.Capabilities {
					if caps[capability] || slices.Contains(t.MissingCapabilities, capability) {
						continue
					}
					t.MissingCapabilities = append(t.MissingCapabilities, capability)
					for _, observation := range env.Capabilities {
						if observation.Capability == capability {
							t.Reason = observation.Reason
						}
					}
				}
			}
		}
		if t.Reason == "" && preflight != nil {
			t.Reason = preflight(ctx, t)
			if t.Reason != "" {
				t.MissingPrivileges = a.Privileges
			}
		}
		if t.Reason != "" {
			t.Status = model.Skipped
			if err = s.AppendTask(ctx, t); err != nil {
				return result, err
			}
			result.Skipped++
			continue
		}
		pending = append(pending, t)
	}
	for len(pending) > 0 {
		end := 1
		for end < len(pending) && pending[end].Priority.Rank == pending[0].Priority.Rank {
			end++
		}
		err = runRank(ctx, s, pending[:end], &result, func(ctx context.Context, t model.CollectionTask) (bool, error) {
			return run(ctx, s, t, env, catalog[t.TypeID])
		})
		if err != nil {
			return result, err
		}
		pending = pending[end:]
	}
	_, err = s.Finish(ctx, result.RootFile)
	return result, err
}

// Только диспетчер меняет счётчики и фиксирует начало задач в порядке очереди.
// При ошибке хранилища он отменяет соседние потоки и дожидается их выхода.
func runRank(parent context.Context, s *storage.Session, tasks []model.CollectionTask, result *Receipt, run func(context.Context, model.CollectionTask) (bool, error)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type outcome struct {
		failed bool
		err    error
	}
	done := make(chan outcome, result.Workers)
	active := 0
	var failure error
	for active > 0 || (len(tasks) > 0 && failure == nil) {
		if failure == nil && len(tasks) > 0 && active < result.Workers {
			task := tasks[0]
			tasks = tasks[1:]
			start := time.Now().UTC()
			task.Status = model.Collecting
			task.StartedAt = &start
			if err := s.AppendTask(ctx, task); err != nil {
				failure = err
				cancel()
				continue
			}
			active++
			go func() {
				failed, err := run(ctx, task)
				done <- outcome{failed, err}
			}()
			continue
		}
		out := <-done
		active--
		if out.err != nil {
			if failure == nil {
				failure = out.err
				cancel()
			}
		} else if out.failed {
			result.Failed++
		} else {
			result.Verified++
		}
	}
	return failure
}

type observedReader struct {
	io.Reader
	result <-chan model.Consistency
}

func (r observedReader) Consistency() model.Consistency {
	select {
	case result := <-r.result:
		return result
	default:
		// Таймаут мог закрыть канал данных до выхода коллектора.
		return model.Consistency{Status: "incomplete"}
	}
}

// Время синхронизации начальной записи уже входит в бюджет задачи.
func taskDeadline(parent context.Context, t model.CollectionTask) (context.Context, context.CancelFunc) {
	start := time.Now()
	if t.StartedAt != nil {
		start = *t.StartedAt
	}
	return context.WithDeadline(parent, start.Add(time.Duration(t.TimeoutSeconds)*time.Second))
}

func execute(parent context.Context, e engine, s *storage.Session, t model.CollectionTask, env model.Environment, a model.ArtifactType, version string) (bool, error) {
	ctx, cancel := taskDeadline(parent, t)
	defer cancel()
	unknown := model.OptionalID{State: model.Unknown, Reason: "не определено при сборе"}
	na := model.OptionalID{State: model.Inapplicable, Reason: "самостоятельный Docker"}
	cc := model.ContainerContext{NodeID: env.NodeID, BootID: env.BootID, ContainerID: na, PodUID: na, Namespace: na, ImageDigest: unknown}
	id := t.Object.ID
	if t.Object.Kind == model.ContainerObject {
		cc.ContainerID = model.OptionalID{State: model.Known, Value: &id}
	}
	if t.Object.Kind == model.ImageObject {
		cc.ImageDigest = model.OptionalID{State: model.Known, Value: &id}
	}
	prov := model.Provenance{Collector: a.Collector, ToolVersion: version, Context: cc, TimeReference: env.TimeReference}
	path := "/containers/" + id + "/json"
	observation := model.Consistency{Status: "no_change_detected", Changes: map[string]int{}}
	var produce func(io.Writer) error
	switch t.TypeID {
	case "ctr.net":
		prov.Source = path + "#State.Pid"
		prov.Method = "чтение /proc/PID/net с повторной проверкой namespace и экземпляра"
		prov.Representation = "JSON, исходные таблицы сокетов в base64"
		prov.Limitations = []string{"снимок сетевого пространства имён, время установления соединения неизвестно"}
		produce = func(w io.Writer) error { return e.live(ctx, id, t.TypeID, w, &observation) }
	case "ctr.upper":
		prov.Source = path + "#GraphDriver.Data.UpperDir"
		prov.Method = "сопоставление overlay2 с mountinfo и архивирование GNU tar"
		prov.Representation = "ZIP с upper.tar в формате PAX, capture.json и tar.stderr"
		prov.Limitations = []string{"живое верхнее дерево, без нижних слоёв и внешних томов"}
		produce = func(w io.Writer) error { return e.live(ctx, id, t.TypeID, w, &observation) }
	case "host.audit":
		prov.Source = auditPath
		prov.Method = "закрепление журналов auditd и ротаций"
		prov.Representation = "tar с исходными файлами"
		prov.Limitations = []string{"полнота исторической регистрации не подтверждена"}
		produce = func(w io.Writer) error { return archiveLogs(ctx, auditPath, w, &observation) }
	case "img.meta":
		observation.Status = "not_checked"
		prov.Source = "/images/" + id
		prov.Method = "Docker inspect, history, imagedb overlay2 и containerd Content (moby)"
		prov.Representation = "JSON, документы в base64"
		prov.Limitations = []string{"отсутствующие локальные документы перечислены в missing"}
		produce = func(w io.Writer) error { return e.metadata(ctx, id, w) }
	case "img.registry":
		observation.Status = "not_checked"
		prov.Source = "https://registry-1.docker.io/v2/"
		prov.Method = "анонимное чтение по digest и проверка SHA-256"
		prov.Representation = "JSON, документы OCI в base64 и сравнение config"
		prov.Limitations = []string{"без проверки слоёв и подписей"}
		produce = func(w io.Writer) error { return e.registry(ctx, id, w) }
	case "host.proc":
		prov.Source = "/proc"
		prov.Method = "чтение каталогов PID"
		prov.Representation = "JSONL, исходные stat и cgroup в base64"
		prov.Limitations = []string{"срез неатомарен, ошибки отдельных полей записаны в строках PID"}
		produce = func(w io.Writer) error { return proc(ctx, "/proc", w, &observation) }
	case "ctr.inspect":
		observation.Status = "not_checked"
		prov.Source = path
		prov.Method = "Docker Engine HTTP GET"
		prov.Representation = "исходное тело ответа JSON"
		produce = func(w io.Writer) error {
			r, err := e.get(ctx, path)
			if err != nil {
				return err
			}
			defer r.Close()
			_, err = io.Copy(w, r)
			return err
		}
	case "ctr.logs":
		prov.Source = path + "#LogPath"
		prov.Method = "чтение json-file и ротаций"
		prov.Representation = "tar с исходными файлами"
		prov.Limitations = []string{"файлы читаются последовательно до размера при открытии, возможна ротация во время сбора"}
		produce = func(w io.Writer) error { return e.logs(ctx, id, w, &observation) }
	}
	if produce == nil {
		return false, fmt.Errorf("нет коллектора %s", t.TypeID)
	}
	return saveStream(parent, ctx, cancel, s, t, prov, &observation, produce)
}

func saveStream(parent, ctx context.Context, cancel context.CancelFunc, s *storage.Session, t model.CollectionTask, prov model.Provenance, observation *model.Consistency, produce func(io.Writer) error) (bool, error) {
	r, w := io.Pipe()
	done := make(chan struct{})
	result := make(chan model.Consistency, 1)
	go func() {
		defer close(done)
		err := produce(w)
		if len(observation.Changes) > 0 && observation.Status == "no_change_detected" {
			observation.Status = "changed"
		}
		result <- *observation
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		w.CloseWithError(err)
	}()
	// Закрытие читающего конца возвращало хранилищу io.ErrClosedPipe.
	// Причину отмены передаём читателю через пишущий конец.
	stop := context.AfterFunc(ctx, func() { w.CloseWithError(ctx.Err()) })
	_, err := s.Save(parent, model.Artifact{TaskID: t.ID, TypeID: t.TypeID, Object: t.Object, Provenance: prov}, observedReader{r, result})
	r.Close()
	cancel()
	stop()
	<-done
	if errors.Is(err, storage.ErrPartialSource) && parent.Err() == nil {
		return true, nil
	}
	return false, err
}
