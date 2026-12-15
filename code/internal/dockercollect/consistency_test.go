package dockercollect

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nir.local/forensics/internal/model"
)

type changeOnWrite struct {
	bytes.Buffer
	change func()
}

func (w *changeOnWrite) Write(data []byte) (int, error) {
	if w.change != nil {
		w.change()
		w.change = nil
	}
	return w.Buffer.Write(data)
}

func TestPinnedRotation(t *testing.T) {
	dir := t.TempDir()
	base := "test-json.log"
	path := filepath.Join(dir, base)
	write := func(name, data string) {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "first")
	write(path+".1", "older")
	out := &changeOnWrite{change: func() {
		// Старейший файл удаляется при переименовании до копирования его байтов.
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		write(path, "second")
	}}
	obs := model.Consistency{Changes: map[string]int{}}
	if err := archiveLogs(context.Background(), path, out, &obs); err != nil {
		t.Fatal(err)
	}
	if obs.Retries != 1 || obs.Changes["rotation_or_missing"] != 1 {
		t.Fatal(obs)
	}
	expected := map[string]string{base: "first", base + ".1": "older", "retry/" + base: "second"}
	tr := tar.NewReader(out)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil || expected[header.Name] != string(data) {
			t.Fatalf("ошибка записи %s", header.Name)
		}
		delete(expected, header.Name)
	}
	if len(expected) > 0 {
		t.Fatal(expected)
	}
}

func TestProcessSetChanges(t *testing.T) {
	dir := t.TempDir()
	makePID := func(pid string) {
		if err := os.Mkdir(filepath.Join(dir, pid), 0700); err != nil {
			t.Fatal(err)
		}
	}
	makePID("12")
	out := &changeOnWrite{change: func() {
		if err := os.Remove(filepath.Join(dir, "12")); err != nil {
			t.Fatal(err)
		}
		makePID("13")
	}}
	obs := model.Consistency{Changes: map[string]int{}}
	if err := proc(context.Background(), dir, out, &obs); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"identity_unconfirmed", "appeared", "disappeared"} {
		if obs.Changes[name] != 1 {
			t.Fatal(obs)
		}
	}
	stat := []byte("12 (a)b c) S " + strings.Repeat("0 ", 18) + "123 456")
	if startTicks(stat) != "123" || startTicks([]byte("12 (x)")) != "" {
		t.Fatal("ошибка извлечения времени старта")
	}
}
