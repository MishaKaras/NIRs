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
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
)

type runtimeState struct {
	ID    string
	State struct {
		Pid       int
		Running   bool
		StartedAt string
	}
	GraphDriver struct {
		Name string
		Data struct{ UpperDir string }
	}
}

func (e engine) running(ctx context.Context, id string) (runtimeState, error) {
	var info runtimeState
	if err := e.decode(ctx, "/containers/"+id+"/json", &info); err != nil {
		return info, err
	}
	if info.ID != id || !info.State.Running || info.State.Pid <= 1 || info.State.StartedAt == "" {
		return info, fmt.Errorf("нет работающего экземпляра: %w", os.ErrNotExist)
	}
	return info, nil
}

func (e engine) live(ctx context.Context, id, kind string, w io.Writer, obs *model.Consistency) error {
	info, err := e.running(ctx, id)
	if err != nil {
		return err
	}
	path := filepath.Join("/proc", strconv.Itoa(info.State.Pid))
	root, err := os.OpenRoot(path)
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
	if startTicks(stat) == "" || !belongsToContainer(group, id) {
		return fmt.Errorf("PID не подтверждён по cgroup")
	}
	if kind == "ctr.net" {
		err = network(ctx, root, info.State.Pid, stat, group, w)
	} else {
		err = upper(ctx, root, info, w, obs)
	}
	if err != nil {
		return err
	}
	after, err := e.running(ctx, id)
	if err != nil {
		return err
	}
	final, err := root.ReadFile("stat")
	if err != nil {
		return err
	}
	finalGroup, err := root.ReadFile("cgroup")
	if err != nil {
		return err
	}
	if !sameProcess(info, after, stat, final) || !bytes.Equal(group, finalGroup) {
		obs.Changes["identity_changed"]++
		return fmt.Errorf("сменился экземпляр контейнера или процесса")
	}
	return nil
}

func belongsToContainer(group []byte, id string) bool {
	for _, line := range strings.Split(string(group), "\n") {
		path, ok := strings.CutPrefix(line, "0::/")
		if ok && (slices.Contains(strings.Split(path, "/"), "docker-"+id+".scope") || path == "docker/"+id) {
			return true
		}
	}
	return false
}

func sameProcess(before, after runtimeState, initial, final []byte) bool {
	ticks := startTicks(initial)
	return before.ID == after.ID && before.State == after.State && before.GraphDriver == after.GraphDriver &&
		ticks != "" && ticks == startTicks(final)
}

func network(ctx context.Context, root *os.Root, pid int, stat, group []byte, w io.Writer) error {
	ns, err := root.Readlink("ns/net")
	if err != nil {
		return err
	}
	tables := map[string][]byte{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6", "unix"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := root.ReadFile("net/" + name)
		if err != nil {
			return err
		}
		tables[name] = data
	}
	after, err := root.Readlink("ns/net")
	if err != nil {
		return err
	}
	if ns != after {
		return fmt.Errorf("сменилось сетевое пространство имён")
	}
	return json.NewEncoder(w).Encode(map[string]any{"pid": pid, "stat": stat, "cgroup": group, "namespace": ns, "tables": tables})
}

var overlayPath = regexp.MustCompile("^/var/lib/docker/overlay2/[0-9a-f]{64}/diff$")

func mountProof(data []byte, path string) string {
	for _, line := range strings.Split(string(data), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, options := strings.Fields(left), strings.Fields(right)
		if ok && len(fields) >= 6 && fields[4] == "/" && fields[3] == "/" && len(options) == 3 && options[0] == "overlay" && slices.Contains(strings.Split(options[2], ","), "upperdir="+path) {
			return line
		}
	}
	return ""
}

func upper(ctx context.Context, root *os.Root, info runtimeState, w io.Writer, obs *model.Consistency) error {
	path := info.GraphDriver.Data.UpperDir
	if info.GraphDriver.Name != "overlay2" || !overlayPath.MatchString(path) {
		return errors.ErrUnsupported
	}
	return archiveUpper(ctx, root, path, w, obs)
}

func archiveUpper(ctx context.Context, root *os.Root, path string, w io.Writer, obs *model.Consistency) error {
	mounts, err := root.ReadFile("mountinfo")
	if err != nil {
		return err
	}
	proof := mountProof(mounts, path)
	if proof == "" {
		return fmt.Errorf("верхний слой не подтверждён")
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if real != path {
		return errors.ErrUnsupported
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	original, err := dir.Stat()
	if err != nil {
		return err
	}
	if !original.IsDir() {
		return errors.ErrUnsupported
	}
	if err = packUpper(ctx, dir, proof, w, obs); err != nil {
		return err
	}
	current, err := os.Stat(path)
	if err != nil {
		return err
	}
	mounts, err = root.ReadFile("mountinfo")
	if err != nil {
		return err
	}
	if !os.SameFile(original, current) || mountProof(mounts, path) != proof {
		return fmt.Errorf("изменилось монтирование верхнего слоя")
	}
	return nil
}

// ZIP без сжатия хранит поток GNU tar и диагностику даже при ненулевом коде выхода.
func packUpper(ctx context.Context, dir *os.File, proof string, w io.Writer, obs *model.Consistency) error {
	archive := zip.NewWriter(w)
	out, err := archive.CreateHeader(&zip.FileHeader{Name: "upper.tar", Method: zip.Store})
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/tar", "--format=pax", "--xattrs", "--xattrs-include=*", "--acls", "--numeric-owner", "--one-file-system", "-cpf", "-", "-C", "/proc/self/fd/3", ".")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{dir}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	cmd.Stdout = out
	started := time.Now().UTC()
	runErr := cmd.Run()
	ended := time.Now().UTC()
	stderr, err := archive.Create("tar.stderr")
	if err != nil {
		return err
	}
	if _, err = stderr.Write(diagnostic.Bytes()); err != nil {
		return err
	}
	metadata, err := archive.Create("capture.json")
	if err != nil {
		return err
	}
	if err = json.NewEncoder(metadata).Encode(map[string]any{"started_at": started, "ended_at": ended, "exit_code": cmd.ProcessState.ExitCode(), "mountinfo": proof, "upperdir": dir.Name()}); err != nil {
		return err
	}
	if err = archive.Close(); err != nil {
		return err
	}
	if diagnostic.Len() > 0 || runErr != nil {
		obs.Status = "incomplete"
		obs.Changes["tar_diagnostic"]++
	}
	return runErr
}
