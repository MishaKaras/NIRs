package dockercollect

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	snapshots "github.com/containerd/containerd/api/services/snapshots/v1"
	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"nir.local/forensics/internal/model"
)

const kubeAuditPath = "/var/lib/rancher/k3s/server/logs/audit.log"

var criSuffix = regexp.MustCompile("^[0-9]{8}-[0-9]{6}(\\.gz)?$")
var kubeAuditName = regexp.MustCompile("^audit-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}\\.[0-9]{3}\\.log(\\.gz)?$")
var criFileName = regexp.MustCompile("^[0-9]+\\.log$")
var snapshotPath = regexp.MustCompile("^/var/lib/rancher/k3s/agent/containerd/io\\.containerd\\.snapshotter\\.v1\\.overlayfs/snapshots/[0-9]+/fs$")

func criRotation(base, name string) bool {
	suffix, ok := strings.CutPrefix(name, base+".")
	return ok && criSuffix.MatchString(suffix)
}
func kubeAuditRotation(base, name string) bool { return kubeAuditName.MatchString(name) }

func criLogPath(s *cri.ContainerStatus) (string, error) {
	path := s.LogPath
	pod := s.Labels["io.kubernetes.pod.namespace"] + "_" + s.Labels["io.kubernetes.pod.name"] + "_" + s.Labels["io.kubernetes.pod.uid"]
	expected := filepath.Join("/var/log/pods", pod, s.GetMetadata().GetName())
	if !strings.HasPrefix(expected, "/var/log/pods/") || !criFileName.MatchString(filepath.Base(path)) || filepath.Dir(path) != expected || filepath.Clean(path) != path {
		return "", fmt.Errorf("неподдерживаемый CRI log_path: %w", errors.ErrUnsupported)
	}
	if resolved, err := filepath.EvalSymlinks(expected); err != nil || resolved != expected {
		return "", fmt.Errorf("каталог CRI журнала недоступен или перенаправлен")
	}
	return path, nil
}

func (k *k3sSources) status(ctx context.Context, id string) (*cri.ContainerStatusResponse, error) {
	out, err := k.cri.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: id, Verbose: true})
	if status.Code(err) == codes.NotFound {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	expected := k.containers[id]
	if expected == nil {
		for _, c := range k.dns {
			if c.Id == id {
				expected = c
				break
			}
		}
	}
	s := out.GetStatus()
	if s.GetId() != id || expected == nil || !containerMatchesPod(s.GetLabels(), podIdentity{expected.Labels["io.kubernetes.pod.uid"], expected.Labels["io.kubernetes.pod.name"], expected.Labels["io.kubernetes.pod.namespace"]}) ||
		s.GetMetadata().GetName() != expected.GetMetadata().GetName() || s.GetCreatedAt() != expected.GetCreatedAt() {
		return nil, fmt.Errorf("CRI вернул другой экземпляр контейнера")
	}
	return out, nil
}

func (k *k3sSources) runtimeCollector(ctx context.Context, t model.CollectionTask, p *model.Provenance, obs *model.Consistency) func(io.Writer) error {
	id := t.Object.ID
	switch t.TypeID {
	case "ctr.inspect":
		obs.Status = "not_checked"
		p.Method = "CRI v1 ContainerStatus с verbose"
		p.Representation = "protobuf JSON, имена полей proto"
		return func(w io.Writer) error {
			state, err := k.status(ctx, id)
			if err != nil {
				return err
			}
			raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(state)
			if err != nil {
				return err
			}
			_, err = w.Write(raw)
			return err
		}
	case "ctr.logs":
		p.Method = "CRI v1 log_path и закрепление файлов ротации kubelet"
		p.Representation = "tar, исходные строки CRI"
		return func(w io.Writer) error { return k.logsCRI(ctx, id, w, obs) }
	case "net.dns":
		p.Method = "CRI ContainerStatus контейнеров CoreDNS и закрепление журналов"
		p.Representation = "ZIP из tar по ID контейнера и capture.json"
		p.Limitations = []string{"журнал CoreDNS имеет охват сервиса, принадлежность запроса контейнеру требует корреляции"}
		return func(w io.Writer) error { return k.dnsLogs(ctx, w, obs) }
	case "ctr.net":
		p.Method = "CRI v1, containerd Tasks и чтение /proc/PID/net"
		p.Representation = "JSON, исходные stat, cgroup и таблицы в base64"
		p.Limitations = []string{"таблицы принадлежат сетевому пространству имён пода"}
	default:
		p.Method = "containerd Containers/Tasks/Snapshots, mountinfo и GNU tar"
		p.Representation = "ZIP с upper.tar в формате PAX, capture.json и tar.stderr"
		p.Limitations = []string{"живое верхнее дерево, без нижних слоёв и внешних томов"}
	}
	return func(w io.Writer) error { return k.liveCRI(ctx, id, t.TypeID, w, obs) }
}

func (k *k3sSources) logsCRI(ctx context.Context, id string, w io.Writer, obs *model.Consistency) error {
	state, err := k.status(ctx, id)
	if err != nil {
		return err
	}
	path, err := criLogPath(state.Status)
	if err != nil {
		return err
	}
	return archiveLogSet(ctx, path, w, obs, criRotation)
}

func (k *k3sSources) dnsLogs(ctx context.Context, w io.Writer, obs *model.Consistency) error {
	archive := zip.NewWriter(w)
	sources := map[string]string{}
	var failure error
	for _, c := range k.dns {
		state, err := k.status(ctx, c.Id)
		path := ""
		if err == nil {
			path, err = criLogPath(state.Status)
		}
		if err == nil {
			var stream io.Writer
			stream, err = archive.CreateHeader(&zip.FileHeader{Name: c.Id + ".tar", Method: zip.Store})
			if err != nil {
				return err
			}
			child := model.Consistency{Changes: map[string]int{}}
			err = archiveLogSet(ctx, path, stream, &child, criRotation)
			for key, count := range child.Changes {
				obs.Changes[key] += count
			}
			obs.Retries = max(obs.Retries, child.Retries)
			if child.Status == "incomplete" {
				obs.Status = child.Status
			}
		}
		if err != nil {
			failure = err
			sources[c.Id] = "журнал недоступен: " + err.Error()
		} else {
			sources[c.Id] = path
		}
	}
	meta, err := archive.Create("capture.json")
	if err != nil {
		return err
	}
	if err = json.NewEncoder(meta).Encode(sources); err != nil {
		return err
	}
	return errors.Join(failure, archive.Close())
}

func (k *k3sSources) pid(ctx context.Context, id string) (int, error) {
	task, err := tasks.NewTasksClient(k.conn).Get(containerdContext(ctx), &tasks.GetRequest{ContainerID: id})
	if status.Code(err) == codes.NotFound {
		return 0, os.ErrNotExist
	}
	if err != nil {
		return 0, err
	}
	if task.GetProcess().GetID() != id || task.GetProcess().GetPid() <= 1 {
		return 0, os.ErrNotExist
	}
	return int(task.Process.Pid), nil
}

func (k *k3sSources) liveCRI(ctx context.Context, id, kind string, w io.Writer, obs *model.Consistency) error {
	initial, err := k.status(ctx, id)
	if err != nil {
		return err
	}
	if initial.Status.State != cri.ContainerState_CONTAINER_RUNNING {
		return os.ErrNotExist
	}
	pid, err := k.pid(ctx, id)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Join("/proc", strconv.Itoa(pid)))
	if err != nil {
		return err
	}
	defer root.Close()
	stat, err := root.ReadFile("stat")
	if err != nil {
		return err
	}
	group, err := root.ReadFile("cgroup")
	if err != nil {
		return err
	}
	ticks := startTicks(stat)
	if ticks == "" || !criCgroup(group, id) {
		return fmt.Errorf("PID не подтверждён по cgroup containerd")
	}
	if kind == "ctr.net" {
		err = network(ctx, root, pid, stat, group, w)
	} else {
		err = k.upperCRI(ctx, id, root, w, obs)
	}
	if err != nil {
		return err
	}
	final, err := k.status(ctx, id)
	if err != nil {
		return err
	}
	after, err := k.pid(ctx, id)
	if err != nil {
		return err
	}
	afterStat, err := root.ReadFile("stat")
	if err != nil {
		return err
	}
	afterGroup, err := root.ReadFile("cgroup")
	if err != nil {
		return err
	}
	if after != pid || ticks != startTicks(afterStat) || !bytes.Equal(group, afterGroup) || final.Status.StartedAt != initial.Status.StartedAt || final.Status.State != cri.ContainerState_CONTAINER_RUNNING {
		obs.Changes["identity_changed"]++
		return fmt.Errorf("изменился процесс или экземпляр CRI")
	}
	return nil
}

func criCgroup(group []byte, id string) bool {
	for _, line := range strings.Split(string(group), "\n") {
		if path, ok := strings.CutPrefix(line, "0::/"); ok && slices.Contains(strings.Split(path, "/"), "cri-containerd-"+id+".scope") {
			return true
		}
	}
	return false
}

func (k *k3sSources) upperCRI(ctx context.Context, id string, root *os.Root, w io.Writer, obs *model.Consistency) error {
	info, err := k.containerInfo(ctx, id)
	if err != nil {
		return err
	}
	if info.GetID() != id || info.Snapshotter != "overlayfs" || info.SnapshotKey == "" {
		return errors.ErrUnsupported
	}
	response, err := snapshots.NewSnapshotsClient(k.conn).Mounts(containerdContext(ctx), &snapshots.MountsRequest{Snapshotter: info.Snapshotter, Key: info.SnapshotKey})
	if err != nil {
		return err
	}
	var path string
	for _, mount := range response.Mounts {
		if mount.Type != "overlay" {
			continue
		}
		for _, option := range mount.Options {
			if upper, ok := strings.CutPrefix(option, "upperdir="); ok {
				if path != "" && path != upper {
					return errors.ErrUnsupported
				}
				path = upper
			}
		}
	}
	if !snapshotPath.MatchString(path) {
		return errors.ErrUnsupported
	}
	return archiveUpper(ctx, root, path, w, obs)
}
