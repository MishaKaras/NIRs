package integrity

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"

	"nir.local/forensics/internal/model"
)

// Diagnosis не подтверждает подлинность: внешняя доверенная точка отсутствует.
type Diagnosis struct {
	Trusted       bool     `json:"trusted"`
	CompleteLines uint64   `json:"complete_lines"`
	Issues        []string `json:"issues"`
	Limitations   []string `json:"limitations"`
}

func Diagnose(ctx context.Context, session string) (Diagnosis, error) {
	result := Diagnosis{Issues: []string{}, Limitations: []string{"без доверенного внешнего корня целостность и завершённость сессии не подтверждены; допуск к анализу запрещён"}}
	root, err := OpenSession(session)
	if err != nil {
		return result, err
	}
	defer root.Close()
	lock, err := Lock(root, false)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	file, err := Regular(root, "manifest.jsonl", os.O_RDONLY)
	if err != nil {
		return result, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	var doc *Document
	line, err := ReadLine(reader)
	if err != nil {
		result.Issues = append(result.Issues, "заголовок манифеста отсутствует или оборван")
	} else {
		header, parseErr := DecodeCanonical[model.SessionHeader](line)
		if parseErr != nil || ValidateHeader(header) != nil {
			result.Issues = append(result.Issues, "заголовок не соответствует формату")
		} else {
			previous, _ := HeaderHash(header)
			result.CompleteLines = 1
			doc = &Document{Header: header, Tasks: map[string]model.CollectionTask{}, Artifacts: map[string]model.Artifact{}, References: map[string]string{}}
			for sequence := uint64(1); sequence <= 1000000; sequence++ {
				if err = ctx.Err(); err != nil {
					return result, err
				}
				line, err = ReadLine(reader)
				if err == io.EOF {
					break
				}
				if err != nil {
					result.Issues = append(result.Issues, "оборванная или слишком длинная строка манифеста")
					break
				}
				entry, decodeErr := DecodeCanonical[model.ManifestEntry](line)
				calculated, hashErr := EntryHash(entry)
				if decodeErr != nil || hashErr != nil || entry.Sequence != sequence || entry.SessionID != header.SessionID || entry.PreviousHash != previous || entry.Hash != calculated {
					result.Issues = append(result.Issues, "нарушена внутренняя структура цепочки")
					break
				}
				payload, payloadErr := DecodeCanonical[model.ManifestPayload](entry.Payload)
				if payloadErr != nil || doc.Apply(payload) != nil {
					result.Issues = append(result.Issues, "нарушены схема или связи записи манифеста")
					break
				}
				previous = entry.Hash
				result.CompleteLines++
				if sequence == 1000000 {
					if _, peekErr := reader.Peek(1); peekErr != io.EOF {
						result.Issues = append(result.Issues, "достигнут лимит чтения манифеста")
					}
				}
			}
			for id, task := range doc.Tasks {
				if task.Status == model.Planned || task.Status == model.Collecting {
					result.Issues = append(result.Issues, "незавершённая задача: "+id)
				}
			}
			if len(doc.Tasks) == 0 {
				result.Issues = append(result.Issues, "в манифесте нет задач")
			}
			if err := checkCustody(ctx, root, doc.Custody, false); err != nil {
				result.Issues = append(result.Issues, "журнал хранения неполон или расходится с манифестом")
			}
			for name := range doc.References {
				f, err := Regular(root, name, os.O_RDONLY)
				if err != nil {
					result.Issues = append(result.Issues, "зарегистрированный файл недоступен: "+name)
				} else {
					f.Close()
				}
			}
		}
	}
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			result.Issues = append(result.Issues, "символическая ссылка: "+name)
		}
		if strings.HasSuffix(name, ".partial") {
			result.Issues = append(result.Issues, "временный/частичный файл: "+name)
		}
		if !entry.IsDir() && doc != nil && name != "manifest.jsonl" && name != "custody.jsonl" && name != ".write.lock" {
			if _, registered := doc.References[name]; !registered {
				result.Issues = append(result.Issues, "незарегистрированный файл: "+name)
			}
		}
		return nil
	})
	if err != nil {
		return result, fmt.Errorf("диагностика дерева не завершена: %w", err)
	}
	sort.Strings(result.Issues)
	return result, nil
}
