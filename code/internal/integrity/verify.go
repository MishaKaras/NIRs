package integrity

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
)

type Service struct{}

func (Service) Verify(ctx context.Context, session string, trusted model.TrustedRoot) (model.VerificationResult, error) {
	return Verify(ctx, session, trusted, false)
}
func Verify(ctx context.Context, session string, trusted model.TrustedRoot, prefix bool) (model.VerificationResult, error) {
	root, err := OpenSession(session)
	if err != nil {
		return model.VerificationResult{}, err
	}
	defer root.Close()
	lock, err := Lock(root, false)
	if err != nil {
		return model.VerificationResult{}, err
	}
	defer lock.Close()
	result, _, err := VerifyAt(ctx, root, trusted, prefix)
	return result, err
}

// VerifyAt вызывается владельцем уже взятой блокировки сессии.
func VerifyAt(ctx context.Context, root *os.Root, trusted model.TrustedRoot, prefix bool) (model.VerificationResult, *Document, error) {
	result := model.VerificationResult{SessionID: trusted.SessionID, Scope: "full", Artifacts: map[string]model.IntegrityCheck{}, DerivedFiles: map[string]model.IntegrityCheck{}, Limitations: []string{}, Pending: []string{}, IncompleteArtifacts: []string{}}
	if prefix {
		result.Scope = "prefix"
	}
	doc, err := ReadDocument(ctx, root, trusted, prefix)
	if err != nil {
		return result, nil, err
	}
	result.ManifestOK = true
	result.VerifiedRoot = doc.Root
	result.UnanchoredTail = doc.Tail
	if doc.Tail {
		result.Limitations = append(result.Limitations, "проверен только префикс; поздние записи не проверены")
	}
	if err = checkCustody(ctx, root, doc.Custody, prefix); err != nil {
		if ctx.Err() != nil {
			return result, doc, ctx.Err()
		}
		result.Limitations = append(result.Limitations, err.Error())
	} else {
		result.CustodyOK = true
	}
	failed := false
	now := time.Now().UTC()
	paths := make([]string, 0, len(doc.References))
	for name := range doc.References {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	for _, name := range paths {
		if err = ctx.Err(); err != nil {
			return result, doc, err
		}
		hash, size, readErr := HashFile(ctx, root, name)
		if ctx.Err() != nil {
			return result, doc, ctx.Err()
		}
		status := model.IntegrityCheck{Status: model.IntegrityOK, CheckedAt: &now}
		if readErr != nil || hash != doc.References[name] {
			failed = true
			status.Status = model.IntegrityCorrupted
			status.Reason = "файл недоступен или SHA-256 не совпал"
		}
		isArtifact := false
		for id, a := range doc.Artifacts {
			if a.RawRef == name {
				isArtifact = true
				if readErr == nil && size != a.Size {
					failed = true
					status.Status = model.IntegrityCorrupted
					status.Reason = "размер файла не совпал"
				}
				result.Artifacts[id] = status
				if a.Status == model.Failed {
					result.IncompleteArtifacts = append(result.IncompleteArtifacts, id)
				}
			}
		}
		if !isArtifact {
			result.DerivedFiles[name] = status
			if status.Status != model.IntegrityOK {
				result.Limitations = append(result.Limitations, "повреждён производный файл: "+name)
			}
		}
	}
	for id, task := range doc.Tasks {
		if task.Status == model.Planned || task.Status == model.Collecting {
			result.Pending = append(result.Pending, "незавершённая задача: "+id)
		}
		if task.Status == model.Failed && task.ArtifactID == nil {
			result.Limitations = append(result.Limitations, "задача завершилась без артефакта: "+id)
		}
	}
	for id, a := range doc.Artifacts {
		task := doc.Tasks[a.TaskID]
		if task.ArtifactID == nil || *task.ArtifactID != id || task.Status == model.Planned || task.Status == model.Collecting {
			result.Pending = append(result.Pending, "артефакт без завершённой задачи: "+id)
		}
		operations := map[string]bool{}
		for _, record := range doc.Custody {
			if record.ArtifactID == id {
				operations[record.Operation] = true
			}
		}
		if !operations["collect"] || !operations["store"] || !operations["verify"] {
			result.Pending = append(result.Pending, "неполный журнал операций артефакта: "+id)
		}
	}
	if len(doc.Tasks) == 0 {
		result.Pending = append(result.Pending, "в сессии нет задач")
	}
	if !prefix {
		err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if walkErr != nil {
				return walkErr
			}
			if name == "." {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				result.Pending = append(result.Pending, "символическая ссылка: "+name)
				return nil
			}
			if entry.IsDir() {
				if info.Mode().Perm() != 0700 {
					result.Pending = append(result.Pending, "права каталога: "+name)
				}
				return nil
			}
			if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				result.Pending = append(result.Pending, "тип или права файла: "+name)
			}
			if name != "manifest.jsonl" && name != "custody.jsonl" && name != ".write.lock" {
				if _, ok := doc.References[name]; !ok {
					result.Pending = append(result.Pending, "незарегистрированный файл: "+name)
				}
			}
			return nil
		})
		if err != nil {
			result.Pending = append(result.Pending, "не удалось проверить дерево сессии")
		}
	}
	if ctx.Err() != nil {
		return result, doc, ctx.Err()
	}
	sort.Strings(result.Pending)
	sort.Strings(result.IncompleteArtifacts)
	sort.Strings(result.Limitations)
	var errs []error
	if !result.CustodyOK {
		errs = append(errs, ErrCustody)
	}
	if failed {
		errs = append(errs, ErrArtifacts)
	}
	if len(result.Pending) > 0 || len(result.IncompleteArtifacts) > 0 {
		errs = append(errs, ErrIncomplete)
	}
	return result, doc, errors.Join(errs...)
}

// AnalysisAllowed реализует А3: повреждённый манифест блокирует весь анализ,
// повреждённые/неполные исходники исключаются отдельно по VerificationResult.
func AnalysisAllowed(result model.VerificationResult, err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if !result.ManifestOK || !result.CustodyOK || result.Scope != "full" || result.UnanchoredTail || len(result.Pending) > 0 {
		return false
	}
	if err != nil && !errors.Is(err, ErrArtifacts) && !errors.Is(err, ErrIncomplete) {
		return false
	}
	for _, file := range result.DerivedFiles {
		if file.Status != model.IntegrityOK {
			return false
		}
	}
	return true
}
func checkCustody(ctx context.Context, root *os.Root, expected []model.CustodyRecord, prefix bool) error {
	file, err := Regular(root, "custody.jsonl", os.O_RDONLY)
	if err != nil {
		return fmt.Errorf("журнал хранения недоступен")
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	for _, record := range expected {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := ReadLine(reader)
		if err != nil {
			return fmt.Errorf("журнал хранения не завершён")
		}
		if _, err = DecodeCanonical[model.CustodyRecord](line); err != nil {
			return fmt.Errorf("повреждена запись журнала хранения")
		}
		canonical, err := Canonical(record)
		if err != nil || !EqualLine(line, canonical) {
			return fmt.Errorf("журнал хранения расходится с манифестом")
		}
	}
	if !prefix {
		if _, err = reader.Peek(1); err != io.EOF {
			return fmt.Errorf("у журнала хранения есть лишний или оборванный хвост")
		}
	}
	return nil
}
func LoadTrustedRoot(session, filename string) (model.TrustedRoot, error) {
	var result model.TrustedRoot
	external, err := ExternalPath(session, filename)
	if err != nil {
		return result, err
	}
	file, err := os.OpenFile(external, os.O_RDONLY|noFollowFlags(), 0)
	if err != nil {
		return result, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxLineBytes {
		return result, fmt.Errorf("внешний корень должен быть небольшим обычным файлом")
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxLineBytes+1))
	if err != nil || len(raw) > MaxLineBytes {
		return result, fmt.Errorf("не удалось прочитать внешний корень")
	}
	result, err = config.Decode[model.TrustedRoot](raw, filepath.Ext(external))
	if err != nil {
		return result, err
	}
	return result, ValidateRoot(result)
}
