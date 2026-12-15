package storage_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

func TestTaskMustMatchCatalogAndHaveUniqueObjectPair(t *testing.T) {
	for _, kind := range []string{"rank", "timeout", "granularity", "duplicate-pair", "state-skip"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "host.proc")
			task := f.tasks[0]
			task.ID += "-other"
			switch kind {
			case "rank":
				task.Priority.Rank++
			case "timeout":
				task.TimeoutSeconds++
			case "granularity":
				task.Object = model.ObjectRef{Kind: model.ContainerObject, ID: "synthetic-container", NodeID: "synthetic-node"}
				task.Priority.ObjectID = task.Object.Key()
			case "state-skip":
				task.Status = model.Collecting
				now := time.Now().UTC()
				task.StartedAt = &now
			}
			if err := f.session.AppendTask(ctx, task); err == nil {
				t.Fatal("некорректная задача принята")
			}
			// Отказ неправильному входу не должен ломать уже созданную сессию.
			_, err := f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
			check(t, err)
			f.finish(t)
		})
	}
}
func TestProvenanceRejectedBeforeSourceRead(t *testing.T) {
	for _, kind := range []string{"node", "boot", "time", "size"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "host.proc")
			a := input(f.tasks[0])
			before := raw(t, filepath.Join(f.path, "manifest.jsonl"))
			reader := &countReader{}
			switch kind {
			case "node":
				a.Provenance.Context.NodeID = "other"
			case "boot":
				a.Provenance.Context.BootID = "other"
			case "time":
				a.Provenance.TimeReference = model.TimeReference{}
			case "size":
				a.Provenance.Limitations = []string{strings.Repeat("x", integrity.MaxLineBytes)}
			}
			if _, err := f.session.Save(ctx, a, reader); err == nil || reader.count != 0 {
				t.Fatal("некорректное происхождение привело к чтению источника")
			}
			if !bytes.Equal(before, raw(t, filepath.Join(f.path, "manifest.jsonl"))) {
				t.Fatal("неправильный вход изменил манифест")
			}
		})
	}
}

type countReader struct{ count int }

func (r *countReader) Read(b []byte) (int, error) {
	r.count++
	return 0, errors.New("не должен читаться")
}

func TestDamageExcludesOnlyAffectedArtifact(t *testing.T) {
	for _, kind := range []string{"change", "delete", "partial"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "host.proc", "ctr.inspect")
			var bad model.Artifact
			var err error
			if kind == "partial" {
				bad, err = f.session.Save(ctx, input(f.tasks[0]), &failedReader{})
				if err == nil {
					t.Fatal("частичный источник принят как полный")
				}
			} else {
				bad, err = f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
				check(t, err)
			}
			good, err := f.session.Save(ctx, input(f.tasks[1]), bytes.NewReader(source))
			check(t, err)
			f.finish(t)
			if kind == "change" {
				write(t, filepath.Join(f.path, bad.RawRef), []byte("tampered"))
			}
			if kind == "delete" {
				check(t, os.Remove(filepath.Join(f.path, bad.RawRef)))
			}
			s, err := storage.OpenAnalysis(ctx, f.path, f.root, "selective-analysis")
			check(t, err)
			defer s.Close()
			result, verifyErr := s.Verification(ctx)
			if verifyErr == nil || !result.ManifestOK || !result.CustodyOK {
				t.Fatal("исключение артефакта выдано за полную целостность")
			}
			var rejected, accepted bytes.Buffer
			if err = s.CopyVerified(ctx, bad.ID, &rejected); err == nil || rejected.Len() != 0 {
				t.Fatal("исключённый артефакт передан")
			}
			check(t, s.CopyVerified(ctx, good.ID, &accepted))
			if !bytes.Equal(accepted.Bytes(), source) {
				t.Fatal("исправный артефакт не передан")
			}
			_, err = s.SaveDerived(ctx, "analysis", "json", strings.NewReader(`{"excluded":1}`))
			check(t, err)
			latest, err := s.Finish(ctx, filepath.Join(filepath.Dir(f.rootFile), "analysis-root.json"))
			check(t, err)
			check(t, s.Close())
			result, verifyErr = integrity.Verify(ctx, f.path, latest, false)
			if verifyErr == nil || !result.ManifestOK || latest.CollectionRoot != f.root.CollectionRoot {
				t.Fatal("диагностика/корень сбора потеряны при анализе")
			}
		})
	}
}

type rejectingWriter struct{}

func (rejectingWriter) Write([]byte) (int, error) {
	return 0, errors.New("получатель отказал")
}
func TestAnalysisReadFailureDoesNotPermitDerivedCommit(t *testing.T) {
	f := complete(t)
	s, err := storage.OpenAnalysis(ctx, f.path, f.root, "analysis")
	check(t, err)
	defer s.Close()
	before := raw(t, filepath.Join(f.path, "custody.jsonl"))
	if err = s.CopyVerified(ctx, f.artifacts[0].ID, rejectingWriter{}); err == nil {
		t.Fatal("ошибка получателя проигнорирована")
	}
	if !bytes.Equal(before, raw(t, filepath.Join(f.path, "custody.jsonl"))) {
		t.Fatal("неудачное чтение записано как успешное")
	}
	_, err = s.SaveDerived(ctx, "analysis", "json", &failedReader{})
	if err == nil {
		t.Fatal("неполный производный файл принят")
	}
	if _, err = s.Finish(context.Background(), filepath.Join(filepath.Dir(f.rootFile), "failed-analysis.json")); err == nil {
		t.Fatal("незавершённый анализ получил внешний корень")
	}
}
