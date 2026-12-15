package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
)

type partialWriter struct{ err error }

func (w partialWriter) Write(p []byte) (int, error) { return len(p) / 2, w.err }
func TestHashOnlyBytesAcceptedByFile(t *testing.T) {
	for _, err := range []error{nil, io.ErrClosedPipe} {
		t.Run(map[bool]string{true: "short", false: "failure"}[err == nil], func(t *testing.T) {
			var hashed bytes.Buffer
			var failure error
			n, got := (trackedWriter{partialWriter{err}, &hashed, context.Background(), &failure}).Write([]byte("abcdef"))
			if n != 3 || got == nil || failure == nil || hashed.String() != "abc" {
				t.Fatalf("хеш не соответствует принятым байтам: %d %v %q", n, got, hashed.String())
			}
		})
	}
	// Отмена является ошибкой источника, а не ошибкой файловой системы.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	var failure error
	if _, err := (trackedWriter{io.Discard, sha256.New(), canceled, &failure}).Write([]byte("x")); !errors.Is(err, context.Canceled) || failure != nil {
		t.Fatal("отмена ошибочно отнесена к хранилищу")
	}
}
func TestMetadataWriteFailureStopsSession(t *testing.T) {
	catalog, err := config.Load[model.Catalog]("../../configs/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := config.Load[model.Profiles]("../../configs/profiles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	store := filepath.Join(base, "sessions")
	node := "synthetic-node"
	object := model.ObjectRef{Kind: model.NodeObject, ID: node, NodeID: node}
	header := model.SessionHeader{FormatVersion: "1", Descriptor: model.PublicDescriptor{FormatVersion: "1", Scope: model.ScopeExpr{Node: &node}, Storage: store}, Catalog: catalog, Profiles: profiles, Environment: model.Environment{Platform: model.Docker, NodeID: node, BootID: "synthetic-boot", Objects: []model.ObjectRef{object}}}
	header.Environment.TimeReference = model.TimeReference{Reference: "UTC синтетического узла", Method: "не измерено"}
	s, err := Create(store, header, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.manifest.Close(); err != nil {
		t.Fatal(err)
	}
	task := model.CollectionTask{ID: "synthetic-task", TypeID: "host.proc", Object: object, Status: model.Planned, TimeoutSeconds: 15, Priority: model.PriorityKey{Rank: 1, Secondary: 1, TypeID: "host.proc", ObjectID: object.Key()}}
	if err = s.AppendTask(context.Background(), task); err == nil || s.poison == nil {
		t.Fatal("ошибка записи не остановила сессию")
	}
	rootFile := filepath.Join(base, "root.json")
	if _, err = s.Finish(context.Background(), rootFile); err == nil {
		t.Fatal("после ошибки создан корень")
	}
	if _, err = os.Stat(rootFile); !os.IsNotExist(err) {
		t.Fatal("существует неподтверждённый корень")
	}
}
