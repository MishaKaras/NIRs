package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
)

// CopyVerified проверяет исходник до чтения и повторяет хеширование при копировании.
// Получатель обязан отбросить производный результат при любом возвращённом error.
func (s *Session) CopyVerified(ctx context.Context, id string, destination io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable("analysis"); err != nil {
		return err
	}
	result, doc, err := integrity.VerifyAt(ctx, s.root, s.rootValue(), false)
	if !integrity.AnalysisAllowed(result, err) {
		return err
	}
	artifact, ok := doc.Artifacts[id]
	if !ok || artifact.Status == model.Failed || result.Artifacts[id].Status != model.IntegrityOK || destination == nil {
		return fmt.Errorf("артефакт не допущен к анализу")
	}
	file, err := integrity.Regular(s.root, artifact.RawRef, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.CopyBuffer(io.MultiWriter(destination, hash), cancelReader{ctx, file}, make([]byte, 64<<10))
	if err != nil || size != artifact.Size || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		return fmt.Errorf("артефакт изменился при чтении или чтение не завершено")
	}
	if err = s.custodyRecord(id, "verify", artifact.SHA256); err != nil {
		return err
	}
	return s.custodyRecord(id, "read_analysis", artifact.SHA256)
}

// Verification возвращает диагностику и исключения для будущего анализатора.
// Ошибка отдельных исходников сохраняется; она не подменяется общим успехом.
func (s *Session) Verification(ctx context.Context) (model.VerificationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable("analysis"); err != nil {
		return model.VerificationResult{}, err
	}
	result, _, err := integrity.VerifyAt(ctx, s.root, s.rootValue(), false)
	return result, err
}
func (s *Session) SaveDerived(ctx context.Context, kind, extension string, reader io.Reader) (model.ReportReference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveDerived(ctx, kind, extension, reader, "")
}

func (s *Session) SaveReports(ctx context.Context, j, h io.Reader) (model.ReportReference, model.ReportReference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty model.ReportReference
	if err := s.writable("analysis"); err != nil {
		return empty, empty, err
	}
	id, err := integrity.NewID()
	if err != nil {
		return empty, empty, err
	}
	dir := "derived/" + id
	if err = s.root.Mkdir(dir, 0700); err != nil {
		return empty, empty, err
	}
	if err = integrity.SyncDirectory(s.root, "derived"); err != nil {
		return empty, empty, err
	}
	jref, err := s.saveDerived(ctx, "report", "json", j, dir)
	if err != nil {
		return empty, empty, err
	}
	href, err := s.saveDerived(ctx, "report", "html", h, dir)
	return jref, href, err
}

func (s *Session) saveDerived(ctx context.Context, kind, extension string, reader io.Reader, dir string) (model.ReportReference, error) {
	var empty model.ReportReference
	if err := s.writable("analysis"); err != nil {
		return empty, err
	}
	if (kind != "analysis" && kind != "report") || (extension != "json" && extension != "html") || kind == "analysis" && extension != "json" || reader == nil {
		return empty, fmt.Errorf("неверный производный файл")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	id, err := integrity.NewID()
	if err != nil {
		return empty, err
	}
	temporary := "derived/" + id + ".partial"
	name := "derived/" + id + "." + extension
	if dir != "" {
		name = dir + "/report." + extension
		temporary = name + ".partial"
	} else {
		dir = "derived"
	}
	file, err := s.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return empty, err
	}
	hash := sha256.New()
	var writeErr error
	_, copyErr := io.CopyBuffer(trackedWriter{file, hash, ctx, &writeErr}, cancelReader{ctx, reader}, make([]byte, 64<<10))
	err = file.Sync()
	closeErr := file.Close()
	if copyErr != nil || err != nil || closeErr != nil {
		s.poison = fmt.Errorf("производная запись не завершена")
		return empty, fmt.Errorf("производная запись не завершена; временный файл сохранён")
	}
	if err = s.root.Rename(temporary, name); err != nil {
		s.poison = err
		return empty, err
	}
	if err = integrity.SyncDirectory(s.root, dir); err != nil {
		s.poison = err
		return empty, err
	}
	ref := model.ReportReference{Path: name, SHA256: hex.EncodeToString(hash.Sum(nil))}
	payload := model.ManifestPayload{Kind: kind}
	if kind == "report" {
		payload.Report = &ref
	} else {
		payload.Analysis = &ref
	}
	if err = s.append(payload); err != nil {
		s.poison = err
		return empty, err
	}
	return ref, nil
}
