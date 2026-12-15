package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"nir.local/forensics/internal/cli"
	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/coordinator"
	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

var ctx = context.Background()
var source = []byte{'a', '\r', '\n', 0, 255, 'b', '\n'}

type fixture struct {
	session        *storage.Session
	path, rootFile string
	root           model.TrustedRoot
	tasks          []model.CollectionTask
	artifacts      []model.Artifact
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newFixture(t *testing.T, types ...string) *fixture {
	t.Helper()
	base := t.TempDir()
	catalog, err := config.Load[model.Catalog]("../../configs/catalog.yaml")
	check(t, err)
	profiles, err := config.Load[model.Profiles]("../../configs/profiles.yaml")
	check(t, err)
	node := "synthetic-node"
	boot := "synthetic-boot"
	store := filepath.Join(base, "sessions")
	objects := []model.ObjectRef{{Kind: model.NodeObject, ID: node, NodeID: node}, {Kind: model.ContainerObject, ID: "synthetic-container", NodeID: node}}
	header := model.SessionHeader{FormatVersion: model.FormatVersion, Descriptor: model.PublicDescriptor{FormatVersion: model.FormatVersion, Scope: model.ScopeExpr{Node: &node}, Storage: store}, Catalog: catalog, Profiles: profiles, Environment: model.Environment{Platform: model.Docker, NodeID: node, BootID: boot, Objects: objects}}
	header.Environment.TimeReference = syntheticTime()
	selected := []model.ArtifactType{}
	for _, a := range catalog.ArtifactTypes {
		for _, id := range types {
			if a.ID == id {
				selected = append(selected, a)
			}
		}
	}
	plan, err := coordinator.BuildTasks(selected, objects, nil, model.Docker)
	check(t, err)
	session, err := storage.Create(store, header, "synthetic-test")
	check(t, err)
	t.Cleanup(func() { session.Close() })
	f := &fixture{session: session, path: session.Path(), rootFile: filepath.Join(base, "collection-root.json"), tasks: plan.Tasks}
	for _, task := range f.tasks {
		check(t, session.AppendTask(ctx, task))
	}
	return f
}
func input(task model.CollectionTask) model.Artifact {
	unknown := model.OptionalID{State: model.Unknown, Reason: "синтетический источник"}
	return model.Artifact{TaskID: task.ID, TypeID: task.TypeID, Object: task.Object, Provenance: model.Provenance{Source: "synthetic:bytes", Representation: "opaque bytes", Method: "test fixture", Collector: "synthetic", ToolVersion: "1", TimeReference: syntheticTime(), Context: model.ContainerContext{NodeID: "synthetic-node", BootID: "synthetic-boot", ContainerID: unknown, PodUID: unknown, Namespace: unknown, ImageDigest: unknown}}}
}
func syntheticTime() model.TimeReference {
	return model.TimeReference{Reference: "UTC синтетического узла", Method: "смещение и погрешность не измерялись"}
}
func (f *fixture) finish(t *testing.T) {
	t.Helper()
	var err error
	f.root, err = f.session.Finish(ctx, f.rootFile)
	check(t, err)
	check(t, f.session.Close())
}
func complete(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, "host.proc")
	a, err := f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
	check(t, err)
	f.artifacts = append(f.artifacts, a)
	f.finish(t)
	return f
}
func raw(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	check(t, err)
	return b
}
func write(t *testing.T, name string, b []byte) { t.Helper(); check(t, os.WriteFile(name, b, 0600)) }

func TestExactBytesIndependentSHAAndCLI(t *testing.T) {
	f := complete(t)
	name := filepath.Join(f.path, f.artifacts[0].RawRef)
	if !bytes.Equal(raw(t, name), source) {
		t.Fatal("исходные байты изменились")
	}
	independent, err := exec.Command("sha256sum", name).Output()
	check(t, err)
	if strings.Fields(string(independent))[0] != f.artifacts[0].SHA256 {
		t.Fatal("sha256sum не совпал")
	}
	result, err := integrity.Verify(ctx, f.path, f.root, false)
	check(t, err)
	if !result.ManifestOK || !result.CustodyOK || result.Scope != "full" || result.Artifacts[f.artifacts[0].ID].Status != model.IntegrityOK {
		t.Fatalf("неверная проверка: %+v", result)
	}
	root, err := integrity.LoadTrustedRoot(f.path, f.rootFile)
	check(t, err)
	if root != f.root {
		t.Fatal("внешний корень изменился")
	}
	var out, diagnostics bytes.Buffer
	if code := cli.Run([]string{"verify", "--session", f.path, "--root-file", f.rootFile}, &out, &diagnostics); code != 0 {
		t.Fatalf("CLI %d: %s", code, diagnostics.String())
	}
	var decoded model.VerificationResult
	check(t, json.Unmarshal(out.Bytes(), &decoded))
	if !decoded.ManifestOK {
		t.Fatal("CLI потерял результат")
	}
	manifest := raw(t, filepath.Join(f.path, "manifest.jsonl"))
	if bytes.Contains(manifest, []byte(`"access"`)) {
		t.Fatal("access в манифесте")
	}
	// Заголовок и каждое звено независимо пересчитываются стандартным SHA-256.
	lines := bytes.Split(bytes.TrimSuffix(manifest, []byte{'\n'}), []byte{'\n'})
	previous := sha256.Sum256(lines[0])
	for i, line := range lines[1:] {
		var entry model.ManifestEntry
		check(t, json.Unmarshal(line, &entry))
		body := []byte(`{"payload":` + string(entry.Payload) + `,"seq":` + fmtUint(entry.Sequence) + `,"session_id":"` + entry.SessionID + `"}`)
		h := sha256.New()
		h.Write(previous[:])
		h.Write(body)
		sum := h.Sum(nil)
		if hex.EncodeToString(sum) != entry.Hash || entry.Sequence != uint64(i+1) {
			t.Fatal("независимый пересчёт звена не совпал")
		}
		copy(previous[:], sum)
	}
	if hex.EncodeToString(previous[:]) != f.root.ManifestRoot.Root {
		t.Fatal("внешний корень не совпал")
	}
}
func fmtUint(n uint64) string { b, _ := json.Marshal(n); return string(b) }

func TestFiveCorruptionsBlockAnalysis(t *testing.T) {
	for _, kind := range []string{"artifact-change", "artifact-delete", "record-change", "record-delete", "record-swap"} {
		t.Run(kind, func(t *testing.T) {
			f := complete(t)
			artifact := filepath.Join(f.path, f.artifacts[0].RawRef)
			manifest := filepath.Join(f.path, "manifest.jsonl")
			switch kind {
			case "artifact-change":
				write(t, artifact, []byte("tampered"))
			case "artifact-delete":
				check(t, os.Remove(artifact))
			default:
				lines := bytes.Split(bytes.TrimSuffix(raw(t, manifest), []byte{'\n'}), []byte{'\n'})
				switch kind {
				case "record-change":
					lines[1] = bytes.Replace(lines[1], []byte("PLANNED"), []byte("SKIPPED"), 1)
				case "record-delete":
					lines = append(lines[:1], lines[2:]...)
				case "record-swap":
					lines[1], lines[2] = lines[2], lines[1]
				}
				write(t, manifest, append(bytes.Join(lines, []byte{'\n'}), '\n'))
			}
			if _, err := integrity.Verify(ctx, f.path, f.root, false); err == nil {
				t.Fatal("порча не обнаружена")
			}
			s, openErr := storage.OpenAnalysis(ctx, f.path, f.root, "test")
			if strings.HasPrefix(kind, "artifact-") {
				check(t, openErr)
				var rejected bytes.Buffer
				if err := s.CopyVerified(ctx, f.artifacts[0].ID, &rejected); err == nil || rejected.Len() != 0 {
					t.Fatal("повреждённый артефакт передан анализатору")
				}
				check(t, s.Close())
			} else if openErr == nil {
				s.Close()
				t.Fatal("повреждённый манифест допущен к анализу")
			}
			var out, diagnostics bytes.Buffer
			if code := cli.Run([]string{"verify", "--session", f.path, "--root-file", f.rootFile}, &out, &diagnostics); code != 1 {
				t.Fatalf("CLI принял порчу: %d", code)
			}
		})
	}
}
func TestUnfinishedAndUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"torn-manifest", "custody-mismatch", "custody-tail", "orphan-partial", "symlink", "fifo", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			f := complete(t)
			artifact := filepath.Join(f.path, f.artifacts[0].RawRef)
			switch kind {
			case "torn-manifest":
				file, err := os.OpenFile(filepath.Join(f.path, "manifest.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
				check(t, err)
				_, err = file.WriteString(`{"torn":`)
				check(t, err)
				check(t, file.Close())
			case "custody-mismatch":
				write(t, filepath.Join(f.path, "custody.jsonl"), bytes.ReplaceAll(raw(t, filepath.Join(f.path, "custody.jsonl")), []byte("synthetic-test"), []byte("other-actor")))
			case "custody-tail":
				file, err := os.OpenFile(filepath.Join(f.path, "custody.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
				check(t, err)
				_, err = file.WriteString("x")
				check(t, err)
				check(t, file.Close())
			case "orphan-partial":
				write(t, filepath.Join(f.path, "artifacts", "host", "orphan.partial"), []byte("unfinished"))
			case "symlink":
				outside := filepath.Join(t.TempDir(), "outside")
				write(t, outside, source)
				check(t, os.Remove(artifact))
				check(t, os.Symlink(outside, artifact))
			case "fifo":
				check(t, os.Remove(artifact))
				check(t, syscall.Mkfifo(artifact, 0600))
			case "permissions":
				check(t, os.Chmod(artifact, 0644))
			}
			if _, err := integrity.Verify(ctx, f.path, f.root, false); err == nil {
				t.Fatal("небезопасная/незавершённая сессия принята")
			}
		})
	}
}
func TestAnalysisExtendsChainPreservesCollectionRoot(t *testing.T) {
	f := complete(t)
	oldBytes := raw(t, f.rootFile)
	s, err := storage.OpenAnalysis(ctx, f.path, f.root, "synthetic-analysis")
	check(t, err)
	defer s.Close()
	var copied bytes.Buffer
	check(t, s.CopyVerified(ctx, f.artifacts[0].ID, &copied))
	if !bytes.Equal(copied.Bytes(), source) {
		t.Fatal("анализ получил другие байты")
	}
	_, err = s.SaveDerived(ctx, "analysis", "json", strings.NewReader(`{"synthetic":true}`))
	check(t, err)
	_, err = s.SaveDerived(ctx, "report", "html", strings.NewReader("<p>Синтетическая проверка хранения</p>"))
	check(t, err)
	analysisFile := filepath.Join(filepath.Dir(f.rootFile), "analysis-root.json")
	newRoot, err := s.Finish(ctx, analysisFile)
	check(t, err)
	check(t, s.Close())
	if newRoot.CollectionRoot != f.root.CollectionRoot || newRoot.ManifestRoot.Sequence <= f.root.ManifestRoot.Sequence || !bytes.Equal(oldBytes, raw(t, f.rootFile)) {
		t.Fatal("корень сбора переписан")
	}
	if _, err = integrity.Verify(ctx, f.path, f.root, false); err == nil {
		t.Fatal("старый корень подтвердил новый хвост")
	}
	prefix, err := integrity.Verify(ctx, f.path, f.root, true)
	check(t, err)
	if prefix.Scope != "prefix" || !prefix.UnanchoredTail {
		t.Fatal("проверка префикса выдана за полную")
	}
	_, err = integrity.Verify(ctx, f.path, newRoot, false)
	check(t, err)
	// Повреждение после открытия также блокирует чтение до передачи байтов.
	reopened, err := storage.OpenAnalysis(ctx, f.path, newRoot, "synthetic-analysis")
	check(t, err)
	defer reopened.Close()
	write(t, filepath.Join(f.path, f.artifacts[0].RawRef), []byte("tampered"))
	var destination bytes.Buffer
	if err = reopened.CopyVerified(ctx, f.artifacts[0].ID, &destination); err == nil || destination.Len() != 0 {
		t.Fatal("повреждённые данные переданы анализатору")
	}
}

type failedReader struct {
	sent   bool
	cancel context.CancelFunc
}

func (r *failedReader) Read(b []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(b, source), nil
	}
	if r.cancel != nil {
		r.cancel()
		return 0, context.Canceled
	}
	return 0, errors.New("SECRET_SOURCE_ERROR")
}
func TestSourceFailureAndCancellationKeepPartialAndContinue(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(fmtUint(uint64(map[bool]int{false: 0, true: 1}[cancel])), func(t *testing.T) {
			f := newFixture(t, "host.proc", "ctr.inspect")
			readCtx := ctx
			reader := &failedReader{}
			if cancel {
				var cancelFunc context.CancelFunc
				readCtx, cancelFunc = context.WithCancel(ctx)
				defer cancelFunc()
				reader.cancel = cancelFunc
			}
			partial, err := f.session.Save(readCtx, input(f.tasks[0]), reader)
			if err == nil || partial.Status != model.Failed || !strings.HasSuffix(partial.RawRef, ".partial") {
				t.Fatal("частичный источник выдан за полный")
			}
			if !bytes.Equal(raw(t, filepath.Join(f.path, partial.RawRef)), source) {
				t.Fatal("частичные байты потеряны")
			}
			good, err := f.session.Save(ctx, input(f.tasks[1]), bytes.NewReader(source))
			check(t, err)
			if good.Status != model.Stored {
				t.Fatal("следующая задача не сохранена")
			}
			f.finish(t)
			result, err := integrity.Verify(ctx, f.path, f.root, false)
			if !errors.Is(err, integrity.ErrIncomplete) || !result.ManifestOK || !result.CustodyOK || len(result.IncompleteArtifacts) != 1 || len(result.Pending) != 0 {
				t.Fatalf("неверная диагностика: %+v %v", result, err)
			}
			if bytes.Contains(raw(t, filepath.Join(f.path, "manifest.jsonl")), []byte("SECRET_SOURCE_ERROR")) {
				t.Fatal("исходная ошибка раскрыта в метаданных")
			}
			s, err := storage.OpenAnalysis(ctx, f.path, f.root, "test")
			check(t, err)
			defer s.Close()
			var denied, allowed bytes.Buffer
			if err = s.CopyVerified(ctx, partial.ID, &denied); err == nil || denied.Len() != 0 {
				t.Fatal("частичный артефакт допущен к анализу")
			}
			check(t, s.CopyVerified(ctx, good.ID, &allowed))
			if !bytes.Equal(allowed.Bytes(), source) {
				t.Fatal("исправный источник потерян из-за отказа другого")
			}
		})
	}
}
func TestExternalRootImmutableAndOutsideSession(t *testing.T) {
	f := newFixture(t, "host.proc")
	_, err := f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
	check(t, err)
	write(t, f.rootFile, []byte("existing"))
	if _, err = f.session.Finish(ctx, f.rootFile); err == nil || string(raw(t, f.rootFile)) != "existing" {
		t.Fatal("корень перезаписан")
	}
	if _, err = f.session.Finish(ctx, filepath.Join(f.path, "root.json")); err == nil {
		t.Fatal("внутренний корень принят")
	}
	link := filepath.Join(filepath.Dir(f.rootFile), "session-link")
	check(t, os.Symlink(f.path, link))
	if _, err = f.session.Finish(ctx, filepath.Join(link, "root.json")); err == nil {
		t.Fatal("внутренний корень через ссылку принят")
	}
	f.rootFile = filepath.Join(filepath.Dir(f.rootFile), "new-root.json")
	f.finish(t)
	internalRoot := filepath.Join(f.path, "root.json")
	write(t, internalRoot, raw(t, f.rootFile))
	if _, err = integrity.LoadTrustedRoot(f.path, internalRoot); err == nil {
		t.Fatal("проверка доверяет внутреннему корню")
	}
}
func TestLocksAndPendingTasks(t *testing.T) {
	f := newFixture(t, "host.proc")
	if _, err := integrity.Verify(ctx, f.path, model.TrustedRoot{}, false); !errors.Is(err, integrity.ErrBusy) {
		t.Fatalf("нет блокировки читателя: %v", err)
	}
	if s, err := storage.OpenAnalysis(ctx, f.path, model.TrustedRoot{}, "other"); !errors.Is(err, integrity.ErrBusy) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("нет блокировки писателя: %v", err)
	}
	if _, err := f.session.Finish(ctx, f.rootFile); !errors.Is(err, integrity.ErrIncomplete) {
		t.Fatalf("незавершённая задача принята: %v", err)
	}
	if _, err := os.Stat(f.rootFile); !os.IsNotExist(err) {
		t.Fatal("создан корень незавершённого сбора")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.session.Save(canceled, input(f.tasks[0]), bytes.NewReader(source)); !errors.Is(err, context.Canceled) {
		t.Fatal("отмена до записи проигнорирована")
	}
}

// Проверка io.Reader, возвращающего последние байты вместе с EOF.
type finalReader struct{ done bool }

func (r *finalReader) Read(b []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(b, source), io.EOF
}
func TestBytesReturnedWithEOF(t *testing.T) {
	f := newFixture(t, "host.proc")
	a, err := f.session.Save(ctx, input(f.tasks[0]), &finalReader{})
	check(t, err)
	if !bytes.Equal(raw(t, filepath.Join(f.path, a.RawRef)), source) {
		t.Fatal("последние байты потеряны")
	}
	f.finish(t)
}
