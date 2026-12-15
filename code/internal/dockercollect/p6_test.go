package dockercollect

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"nir.local/forensics/internal/model"
)

func TestRepeatedPIDAndForeignCgroup(t *testing.T) {
	id := strings.Repeat("a", 64)
	info := runtimeState{ID: id}
	info.State.Pid = 123
	stat := "123 (process) S " + strings.Repeat("0 ", 18)
	if !sameProcess(info, info, []byte(stat+"10"), []byte(stat+"10")) || sameProcess(info, info, []byte(stat+"10"), []byte(stat+"11")) {
		t.Fatal("ошибка проверки времени создания при одинаковом PID")
	}
	if !belongsToContainer([]byte("0::/system.slice/docker-"+id+".scope\n"), id) || belongsToContainer([]byte("0::/system.slice/docker-"+id+"b.scope\n"), id) {
		t.Fatal("ошибка сопоставления cgroup с контейнером")
	}
}

func TestMountProof(t *testing.T) {
	path := "/var/lib/docker/overlay2/" + strings.Repeat("a", 64) + "/diff"
	mount := "12 13 0:10 / / rw - overlay overlay rw,upperdir=" + path + ",workdir=/work"
	if mountProof([]byte(mount), path) != mount {
		t.Fatal("нет подтверждения")
	}
	for _, line := range []string{strings.Replace(mount, path, path+"2", 1), strings.Replace(mount, "/ / ", "/ /data ", 1), strings.Replace(mount, "upperdir", "lowerdir", 1)} {
		if mountProof([]byte(line), path) != "" {
			t.Fatal("чужой путь принят")
		}
	}
}

func TestUpperChangesDuringRead(t *testing.T) {
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "changing"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = file.Truncate(4 << 20); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var writeErr error
	out := &changeOnWrite{change: func() { _, writeErr = file.WriteAt([]byte("x"), 4<<20) }}
	obs := model.Consistency{Changes: map[string]int{}}
	err = packUpper(context.Background(), root, "test", out, &obs)
	var exit *exec.ExitError
	if writeErr != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || obs.Status != "incomplete" {
		t.Fatalf("tar: %v, запись: %v, статус: %s", err, writeErr, obs.Status)
	}
	archive, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	r, err := archive.Open("tar.stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, err := io.ReadAll(r)
	if err != nil || !bytes.Contains(raw, []byte("file changed as we read it")) {
		t.Fatal("потеряна диагностика tar")
	}
}

func TestAuditAvailability(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if auditCapability(context.Background(), path).Available {
		t.Fatal("журнал отсутствует")
	}
	if err := os.WriteFile(path+".1", []byte("record"), 0600); err != nil {
		t.Fatal(err)
	}
	if !auditCapability(context.Background(), path).Available {
		t.Fatal("доступная ротация пропущена")
	}
}

func TestCompareConfigs(t *testing.T) {
	local := []byte(`{"os":"linux","architecture":"amd64"}`)
	for _, test := range []struct{ raw, result string }{
		{string(local), "match"},
		{`{"os":"linux","architecture":"amd64","config":{}}`, "different"},
		{`{"os":"linux","architecture":"arm64"}`, "impossible"},
		{"", "impossible"},
	} {
		c := compareConfigs([]byte(test.raw), local, "")
		if c.Result != test.result || c.Result == "impossible" && c.Reason == "" {
			t.Fatal(c)
		}
	}
}

func TestRegistryDifferentImage(t *testing.T) {
	negative := os.Getenv("NIR_P6_NEGATIVE_INDEX")
	if negative == "" {
		t.Skip("нужен контрольный индекс Docker Hub")
	}
	ref, err := name.NewDigest("docker.io/library/alpine@" + negative)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	docs, err := registryDocuments(ctx, ref, v1.Platform{OS: "linux", Architecture: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	config, reason := localConfig(os.Getenv("NIR_P6_LOCAL_ID"))
	if c := compareConfigs(config, docs["config"], reason); c.Result != "different" {
		t.Fatal(c)
	}
	missing, reason := localConfig("sha256:" + strings.Repeat("0", 64))
	if c := compareConfigs(missing, docs["config"], reason); c.Result != "impossible" || c.Reason == "" {
		t.Fatal(c)
	}
}
