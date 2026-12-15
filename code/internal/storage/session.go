// Package storage сохраняет исходные байты и append-only записи локальной сессии.
package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
)

type Session struct {
	// Finish и Close ждут завершения всех независимых потоков Save.
	streams                 sync.RWMutex
	active                  map[string]bool
	mu                      sync.Mutex
	path                    string
	root                    *os.Root
	manifest, custody, lock *os.File
	doc                     *integrity.Document
	actor                   string
	phase                   string
	collectionRoot          model.ManifestRoot
	sealed, closed          bool
	poison                  error
}

func (s *Session) Path() string { return s.path }

func Create(storagePath string, header model.SessionHeader, actor string) (*Session, error) {
	if !filepath.IsAbs(storagePath) || filepath.Clean(storagePath) != storagePath || header.Descriptor.Storage != storagePath || actor == "" {
		return nil, fmt.Errorf("неверное хранилище или исполнитель")
	}
	var err error
	if header.SessionID == "" {
		header.SessionID, err = integrity.NewID()
		if err != nil {
			return nil, err
		}
	}
	if header.CreatedAt.IsZero() {
		header.CreatedAt = time.Now().UTC()
	}
	if err = integrity.ValidateHeader(header); err != nil {
		return nil, err
	}
	headerBytes, err := integrity.Canonical(header)
	if err != nil || len(headerBytes) > integrity.MaxLineBytes {
		return nil, fmt.Errorf("неверный или слишком большой заголовок")
	}
	if err = os.MkdirAll(storagePath, 0700); err != nil {
		return nil, err
	}
	sessionPath, err := os.MkdirTemp(storagePath, "session-"+header.SessionID+"-")
	if err != nil {
		return nil, err
	}
	root, err := integrity.OpenSession(sessionPath)
	if err != nil {
		return nil, err
	}
	s := &Session{path: sessionPath, root: root, actor: actor, phase: "collection"}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	for _, directory := range []string{"artifacts", "artifacts/host", "artifacts/container", "artifacts/orchestrator", "artifacts/image", "artifacts/network", "derived"} {
		if err = root.Mkdir(directory, 0700); err != nil {
			return nil, err
		}
	}
	lock, err := root.OpenFile(".write.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lock.Close(); err != nil {
		return nil, err
	}
	s.lock, err = integrity.Lock(root, true)
	if err != nil {
		return nil, err
	}
	s.manifest, err = root.OpenFile("manifest.jsonl", os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	s.custody, err = root.OpenFile("custody.jsonl", os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	h0, err := integrity.HeaderHash(header)
	if err != nil {
		return nil, err
	}
	s.doc = &integrity.Document{Header: header, Root: model.ManifestRoot{Root: h0}, Tasks: map[string]model.CollectionTask{}, Artifacts: map[string]model.Artifact{}, References: map[string]string{}, Custody: []model.CustodyRecord{}}
	if err = writeLine(s.manifest, headerBytes); err != nil {
		return nil, err
	}
	if err = s.custody.Sync(); err != nil {
		return nil, err
	}
	if err = integrity.SyncDirectory(root, "artifacts"); err != nil {
		return nil, err
	}
	if err = integrity.SyncDirectory(root, "."); err != nil {
		return nil, err
	}
	parent, err := os.Open(storagePath)
	if err != nil {
		return nil, err
	}
	err = parent.Sync()
	parent.Close()
	if err != nil {
		return nil, err
	}
	success = true
	return s, nil
}

// OpenAnalysis не открывает сессию для записи, пока целостность не подтверждена.
func OpenAnalysis(ctx context.Context, sessionPath string, trusted model.TrustedRoot, actor string) (*Session, error) {
	if actor == "" {
		return nil, fmt.Errorf("не указан исполнитель")
	}
	root, err := integrity.OpenSession(sessionPath)
	if err != nil {
		return nil, err
	}
	lock, err := integrity.Lock(root, true)
	if err != nil {
		root.Close()
		return nil, err
	}
	s := &Session{path: sessionPath, root: root, lock: lock, actor: actor, phase: "analysis", collectionRoot: trusted.CollectionRoot}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	result, doc, err := integrity.VerifyAt(ctx, root, trusted, false)
	if !integrity.AnalysisAllowed(result, err) {
		return nil, err
	}
	s.doc = doc
	s.manifest, err = integrity.Regular(root, "manifest.jsonl", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	s.custody, err = integrity.Regular(root, "custody.jsonl", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	success = true
	return s, nil
}
func writeLine(file *os.File, line []byte) error {
	data := append(append([]byte{}, line...), '\n')
	n, err := file.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return file.Sync()
}
func (s *Session) writable(phase string) error {
	if s.closed || s.sealed {
		return fmt.Errorf("запись в закрытый этап запрещена")
	}
	if s.poison != nil {
		return fmt.Errorf("сессия остановлена после ошибки хранилища: %w", s.poison)
	}
	if s.phase != phase {
		return fmt.Errorf("операция не относится к текущему этапу")
	}
	return nil
}
func (s *Session) append(payload model.ManifestPayload) error {
	if s.doc.Root.Sequence >= 1000000 {
		return fmt.Errorf("лимит записей манифеста")
	}
	if err := payload.Validate(); err != nil {
		return err
	}
	raw, err := integrity.Canonical(payload)
	if err != nil {
		return err
	}
	entry := model.ManifestEntry{SessionID: s.doc.Header.SessionID, Sequence: s.doc.Root.Sequence + 1, Payload: json.RawMessage(raw), PreviousHash: s.doc.Root.Root}
	entry.Hash, err = integrity.EntryHash(entry)
	if err != nil {
		return err
	}
	encoded, err := integrity.Canonical(entry)
	if err != nil || len(encoded) > integrity.MaxLineBytes {
		return fmt.Errorf("запись слишком велика или не соответствует JCS")
	}
	if err = s.doc.Apply(payload); err != nil {
		return err
	}
	if err = writeLine(s.manifest, encoded); err != nil {
		s.poison = err
		return err
	}
	s.doc.Root = model.ManifestRoot{Sequence: entry.Sequence, Root: entry.Hash}
	return nil
}
func (s *Session) AppendTask(ctx context.Context, task model.CollectionTask) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[task.ID] {
		return fmt.Errorf("задача уже записывает артефакт")
	}
	if err := s.writable("collection"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.append(model.ManifestPayload{Kind: "task", Task: &task})
}
func (s *Session) custodyRecord(id, operation, hash string) error {
	record := model.CustodyRecord{ArtifactID: id, Time: time.Now().UTC(), Operation: operation, Actor: s.actor, ObservedHash: hash}
	if err := s.append(model.ManifestPayload{Kind: "custody", Custody: &record}); err != nil {
		return err
	}
	raw, err := integrity.Canonical(record)
	if err == nil {
		err = writeLine(s.custody, raw)
	}
	if err != nil {
		s.poison = err
	}
	return err
}

// trackedWriter хеширует только байты, реально принятые файловым дескриптором.
type trackedWriter struct {
	file    io.Writer
	hash    io.Writer
	ctx     context.Context
	failure *error
}

func (w trackedWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.file.Write(p)
	if n > 0 {
		if _, hashErr := w.hash.Write(p[:n]); hashErr != nil {
			return n, hashErr
		}
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil && w.failure != nil {
		*w.failure = err
	}
	return n, err
}

type cancelReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r cancelReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// ErrPartialSource возвращается только после успешной регистрации неполного потока.
var ErrPartialSource = errors.New("сохранён неполный результат источника")

// Наблюдения становятся доступны после завершения потока, до фиксации манифеста.
type observedSource interface {
	Consistency() model.Consistency
}

func (s *Session) Save(ctx context.Context, input model.Artifact, reader io.Reader) (model.Artifact, error) {
	s.streams.RLock()
	defer s.streams.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty model.Artifact
	if err := s.writable("collection"); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if reader == nil {
		return empty, fmt.Errorf("нет потока исходных байтов")
	}
	task, ok := s.doc.Tasks[input.TaskID]
	if !ok || s.active[input.TaskID] || (task.Status != model.Planned && task.Status != model.Collecting) {
		return empty, fmt.Errorf("нет запланированной или выполняемой задачи")
	}
	if input.TypeID != task.TypeID || input.Object.Key() != task.Object.Key() {
		return empty, fmt.Errorf("метаданные не соответствуют задаче")
	}
	if input.Provenance.Context.NodeID != s.doc.Header.Environment.NodeID || input.Provenance.Context.BootID != s.doc.Header.Environment.BootID {
		return empty, fmt.Errorf("происхождение не соответствует узлу и загрузке сессии")
	}
	var level model.Level
	for _, a := range s.doc.Header.Catalog.ArtifactTypes {
		if a.ID == task.TypeID {
			level = a.Level
		}
	}
	id, err := integrity.NewID()
	if err != nil {
		return empty, err
	}
	now := time.Now().UTC()
	started := now
	if task.StartedAt != nil {
		started = *task.StartedAt
	}
	artifact := model.Artifact{ID: id, TaskID: task.ID, TypeID: task.TypeID, Object: task.Object, RawRef: "artifacts/" + string(level) + "/" + id + ".raw", HashAlgorithm: "SHA-256", SHA256: hex.EncodeToString(make([]byte, 32)), StartedAt: started, EndedAt: now, Status: model.Stored, Integrity: model.IntegrityCheck{Status: model.Unchecked}, Provenance: input.Provenance}
	if err = artifact.Validate(); err != nil {
		return empty, err
	}
	metadata, err := integrity.Canonical(artifact)
	if err != nil || len(metadata) > integrity.MaxLineBytes-1024 {
		return empty, fmt.Errorf("метаданные не соответствуют JCS или превышают лимит записи")
	}
	if task.Status == model.Planned {
		task.Status = model.Collecting
		task.StartedAt = &started
		if err = s.append(model.ManifestPayload{Kind: "task", Task: &task}); err != nil {
			return empty, err
		}
	}
	temporary := "artifacts/" + string(level) + "/" + id + ".partial"
	file, err := s.root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return empty, err
	}
	if s.active == nil {
		s.active = make(map[string]bool)
	}
	s.active[task.ID] = true
	defer delete(s.active, task.ID)
	hash := sha256.New()
	var writeErr, sourceErr, flushErr, closeErr error
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		defer func() { closeErr = file.Close() }()
		artifact.Size, sourceErr = io.CopyBuffer(trackedWriter{file, hash, ctx, &writeErr}, cancelReader{ctx, reader}, make([]byte, 64<<10))
		flushErr = file.Sync()
	}()
	if writeErr != nil || flushErr != nil || closeErr != nil {
		s.poison = errors.Join(writeErr, flushErr, closeErr)
		return empty, s.poison
	}
	if s.poison != nil {
		return empty, s.poison
	}
	artifact.SHA256 = hex.EncodeToString(hash.Sum(nil))
	artifact.EndedAt = time.Now().UTC()
	if source, ok := reader.(observedSource); ok {
		observation := source.Consistency()
		if sourceErr != nil {
			observation.Status = "incomplete"
		}
		observation.DurationUS = artifact.EndedAt.Sub(started).Microseconds()
		artifact.Provenance.Consistency = &observation
	}
	if sourceErr != nil {
		artifact.Status = model.Failed
		artifact.RawRef = temporary
		artifact.Provenance.Limitations = append(append([]string{}, artifact.Provenance.Limitations...), "источник не завершил передачу; сохранена только полученная часть")
	} else {
		if err = s.root.Rename(temporary, artifact.RawRef); err != nil {
			s.poison = err
			return empty, err
		}
	}
	if err = integrity.SyncDirectory(s.root, "artifacts/"+string(level)); err != nil {
		s.poison = err
		return empty, err
	}
	if err = s.append(model.ManifestPayload{Kind: "artifact", Artifact: &artifact}); err != nil {
		s.poison = err
		return empty, err
	}
	task.EndedAt = &artifact.EndedAt
	task.ArtifactID = &artifact.ID
	task.Status = model.Stored
	if sourceErr != nil {
		task.Status = model.Failed
		task.Reason = "источник не завершил передачу"
		if errors.Is(sourceErr, context.DeadlineExceeded) {
			task.Reason = "истёк таймаут задачи"
		}
		if errors.Is(sourceErr, os.ErrNotExist) {
			task.Reason = "объект источника исчез или отсутствует"
		}
		if errors.Is(sourceErr, errors.ErrUnsupported) {
			task.Reason = "неподдерживаемое представление источника"
		}
		if errors.Is(sourceErr, os.ErrPermission) {
			task.Reason = "отказано в доступе к источнику"
		}
	}
	if err = s.append(model.ManifestPayload{Kind: "task", Task: &task}); err != nil {
		return artifact, err
	}
	for _, operation := range []string{"collect", "store"} {
		if err = s.custodyRecord(id, operation, artifact.SHA256); err != nil {
			return artifact, err
		}
	}
	s.mu.Unlock()
	observed, size, err := integrity.HashFile(context.WithoutCancel(ctx), s.root, artifact.RawRef)
	s.mu.Lock()
	if s.poison != nil {
		return artifact, s.poison
	}
	if err != nil || observed != artifact.SHA256 || size != artifact.Size {
		s.poison = integrity.ErrArtifacts
		return artifact, s.poison
	}
	if err = s.custodyRecord(id, "verify", observed); err != nil {
		return artifact, err
	}
	if sourceErr == nil {
		task.Status = model.Verified
		if err = s.append(model.ManifestPayload{Kind: "task", Task: &task}); err != nil {
			return artifact, err
		}
	}
	if sourceErr != nil {
		return artifact, fmt.Errorf("%w: %w", ErrPartialSource, sourceErr)
	}
	return artifact, nil
}

func (s *Session) rootValue() model.TrustedRoot {
	collection := s.collectionRoot
	if s.phase == "collection" {
		collection = s.doc.Root
	}
	return model.TrustedRoot{FormatVersion: model.FormatVersion, SessionID: s.doc.Header.SessionID, Phase: s.phase, ManifestRoot: s.doc.Root, CollectionRoot: collection}
}
func (s *Session) Finish(ctx context.Context, externalFilename string) (model.TrustedRoot, error) {
	s.streams.Lock()
	defer s.streams.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty model.TrustedRoot
	if err := s.writable(s.phase); err != nil {
		return empty, err
	}
	trusted := s.rootValue()
	result, _, err := integrity.VerifyAt(ctx, s.root, trusted, false)
	// Зарегистрированный частичный источник сохраняет проверяемый корень, но не становится полным.
	if err != nil && !(s.phase == "collection" && errors.Is(err, integrity.ErrIncomplete) && result.ManifestOK && result.CustodyOK && len(result.Pending) == 0 && len(result.IncompleteArtifacts) > 0 && !errors.Is(err, integrity.ErrArtifacts)) {
		if s.phase != "analysis" || !integrity.AnalysisAllowed(result, err) {
			return empty, err
		}
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	external, err := integrity.ExternalPath(s.path, externalFilename)
	if err != nil {
		return empty, err
	}
	raw, err := integrity.Canonical(trusted)
	if err != nil {
		return empty, err
	}
	file, err := os.OpenFile(external, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return empty, err
	}
	err = writeLine(file, raw)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return empty, errors.Join(err, closeErr)
	}
	parent, err := os.Open(filepath.Dir(external))
	if err != nil {
		return empty, err
	}
	err = parent.Sync()
	parent.Close()
	if err != nil {
		return empty, err
	}
	s.collectionRoot = trusted.CollectionRoot
	s.sealed = true
	return trusted, nil
}
func (s *Session) Close() error {
	s.streams.Lock()
	defer s.streams.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	for _, file := range []*os.File{s.manifest, s.custody, s.lock} {
		if file != nil {
			errs = append(errs, file.Close())
		}
	}
	if s.root != nil {
		errs = append(errs, s.root.Close())
	}
	return errors.Join(errs...)
}
