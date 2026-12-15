package integrity

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
)

type Document struct {
	Header     model.SessionHeader
	Root       model.ManifestRoot
	Tasks      map[string]model.CollectionTask
	Artifacts  map[string]model.Artifact
	Custody    []model.CustodyRecord
	References map[string]string
	Tail       bool
}

func ValidateHeader(h model.SessionHeader) error {
	if h.Workers < 0 || h.Workers > 4 {
		return fmt.Errorf("некорректный предел параллелизма")
	}
	_, offset := h.CreatedAt.Zone()
	if h.FormatVersion != model.FormatVersion || !ValidID(h.SessionID) || h.CreatedAt.IsZero() || offset != 0 {
		return fmt.Errorf("неверный заголовок сессии")
	}
	if err := config.ValidatePublicDescriptor(h.Descriptor); err != nil {
		return err
	}
	if err := config.ValidateCatalog(h.Catalog); err != nil {
		return err
	}
	if err := config.ValidateProfiles(h.Profiles, h.Catalog); err != nil {
		return err
	}
	if (h.Environment.Platform != model.Docker && h.Environment.Platform != model.K3s) || h.Environment.NodeID == "" || h.Environment.BootID == "" || len(h.Environment.Objects) == 0 {
		return fmt.Errorf("не заполнен снимок исследуемой среды")
	}
	if err := h.Environment.TimeReference.Validate(); err != nil {
		return err
	}
	capabilities := map[model.Capability]bool{}
	for _, observation := range h.Environment.Capabilities {
		if !slices.Contains([]model.Capability{model.DockerAPI, model.CRI, model.KubernetesAPI, model.KubernetesAudit, model.Auditd, model.DNSLog, model.Registry}, observation.Capability) || capabilities[observation.Capability] || strings.TrimSpace(observation.Reason) == "" {
			return fmt.Errorf("некорректное наблюдение доступности источника")
		}
		capabilities[observation.Capability] = true
	}
	seen := map[string]bool{}
	for _, o := range h.Environment.Objects {
		if o.ID == "" || o.NodeID != h.Environment.NodeID || seen[o.Key()] || !slices.Contains([]model.ObjectKind{model.NodeObject, model.ContainerObject, model.PodObject, model.ImageObject, model.ClusterObject}, o.Kind) || o.Kind == model.NodeObject && o.ID != h.Environment.NodeID {
			return fmt.Errorf("некорректные объекты области")
		}
		seen[o.Key()] = true
	}
	return nil
}

func ReadDocument(ctx context.Context, root *os.Root, trusted model.TrustedRoot, prefix bool) (*Document, error) {
	if err := ValidateRoot(trusted); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	file, err := Regular(root, "manifest.jsonl", os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	line, err := ReadLine(reader)
	if err != nil {
		return nil, fmt.Errorf("%w: заголовок: %v", ErrManifest, err)
	}
	header, err := DecodeCanonical[model.SessionHeader](line)
	if err != nil {
		return nil, fmt.Errorf("%w: заголовок: %v", ErrManifest, err)
	}
	if err = ValidateHeader(header); err != nil || header.SessionID != trusted.SessionID {
		return nil, fmt.Errorf("%w: заголовок или session_id", ErrManifest)
	}
	h0, err := HeaderHash(header)
	if err != nil {
		return nil, err
	}
	doc := &Document{Header: header, Root: model.ManifestRoot{Root: h0}, Tasks: map[string]model.CollectionTask{}, Artifacts: map[string]model.Artifact{}, References: map[string]string{}, Custody: []model.CustodyRecord{}}
	collectionMatched := trusted.CollectionRoot.Sequence == 0 && trusted.CollectionRoot.Root == h0
	for doc.Root.Sequence < trusted.ManifestRoot.Sequence {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		line, err = ReadLine(reader)
		if err != nil {
			return nil, fmt.Errorf("%w: запись %d: %v", ErrManifest, doc.Root.Sequence+1, err)
		}
		entry, err := DecodeCanonical[model.ManifestEntry](line)
		if err != nil {
			return nil, fmt.Errorf("%w: запись %d: %v", ErrManifest, doc.Root.Sequence+1, err)
		}
		if entry.Sequence != doc.Root.Sequence+1 || entry.SessionID != header.SessionID || entry.PreviousHash != doc.Root.Root || !ValidHash(entry.Hash) {
			return nil, fmt.Errorf("%w: нарушены номер, session_id или предыдущее звено", ErrManifest)
		}
		calculated, err := EntryHash(entry)
		if err != nil || calculated != entry.Hash {
			return nil, fmt.Errorf("%w: хеш звена не совпал", ErrManifest)
		}
		payload, err := config.Decode[model.ManifestPayload](entry.Payload, ".json")
		if err != nil {
			return nil, fmt.Errorf("%w: неверная схема payload", ErrManifest)
		}
		inCollection := entry.Sequence <= trusted.CollectionRoot.Sequence
		if !inCollection && payload.Kind != "custody" && payload.Kind != "analysis" && payload.Kind != "report" {
			return nil, fmt.Errorf("%w: исходные записи изменены после корня сбора", ErrManifest)
		}
		if inCollection && (payload.Kind == "analysis" || payload.Kind == "report" || payload.Custody != nil && payload.Custody.Operation == "read_analysis") {
			return nil, fmt.Errorf("%w: анализ попал в этап сбора", ErrManifest)
		}
		if err = doc.Apply(payload); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrManifest, err)
		}
		doc.Root = model.ManifestRoot{Sequence: entry.Sequence, Root: entry.Hash}
		if doc.Root.Sequence == trusted.CollectionRoot.Sequence {
			collectionMatched = doc.Root.Root == trusted.CollectionRoot.Root
		}
	}
	if doc.Root != trusted.ManifestRoot || !collectionMatched {
		return nil, fmt.Errorf("%w: внешний корень не совпал", ErrManifest)
	}
	_, err = reader.Peek(1)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("%w: чтение хвоста", ErrManifest)
	}
	doc.Tail = err == nil
	if doc.Tail && !prefix {
		return nil, fmt.Errorf("%w: есть хвост, не подтверждённый внешним корнем", ErrManifest)
	}
	return doc, nil
}

func (d *Document) Apply(p model.ManifestPayload) error {
	if err := p.Validate(); err != nil {
		return err
	}
	switch p.Kind {
	case "task":
		t := *p.Task
		if !d.hasObject(t.Object) {
			return fmt.Errorf("объект задачи отсутствует в области")
		}
		kind, ok := d.artifactType(t.TypeID)
		if !ok || kind.Granularity != t.Object.Kind || !slices.Contains(kind.Platforms, d.Header.Environment.Platform) || kind.VolatilityRank != t.Priority.Rank || kind.TimeoutSeconds != t.TimeoutSeconds {
			return fmt.Errorf("задача не соответствует типу, платформе, рангу или таймауту каталога")
		}
		if old, ok := d.Tasks[t.ID]; ok {
			if old.TypeID != t.TypeID || old.Object.Key() != t.Object.Key() || old.Priority != t.Priority || old.TimeoutSeconds != t.TimeoutSeconds {
				return fmt.Errorf("изменена идентичность задачи")
			}
			allowed := map[model.TaskStatus][]model.TaskStatus{model.Planned: {model.Collecting, model.Skipped}, model.Collecting: {model.Stored, model.Failed}, model.Stored: {model.Verified, model.Corrupted}, model.Verified: {model.Corrupted, model.Analyzed}}
			valid := false
			for _, next := range allowed[old.Status] {
				if next == t.Status {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("недопустимый переход состояния задачи")
			}
			if old.StartedAt != nil && (t.StartedAt == nil || !old.StartedAt.Equal(*t.StartedAt)) {
				return fmt.Errorf("изменено начало задачи")
			}
			if old.ArtifactID != nil && (t.ArtifactID == nil || *old.ArtifactID != *t.ArtifactID) {
				return fmt.Errorf("изменён артефакт задачи")
			}
			if old.EndedAt != nil && (t.EndedAt == nil || !old.EndedAt.Equal(*t.EndedAt)) {
				return fmt.Errorf("изменён конец задачи")
			}
		} else if t.Status != model.Planned && t.Status != model.Skipped {
			return fmt.Errorf("первая запись задачи должна быть PLANNED или SKIPPED")
		} else {
			for _, old := range d.Tasks {
				if old.TypeID == t.TypeID && old.Object.Key() == t.Object.Key() {
					return fmt.Errorf("повторная пара тип/объект")
				}
			}
		}
		if t.ArtifactID != nil {
			a, ok := d.Artifacts[*t.ArtifactID]
			if !ok || a.TaskID != t.ID {
				return fmt.Errorf("задача ссылается на неизвестный артефакт")
			}
			if t.StartedAt == nil || t.EndedAt == nil || !t.StartedAt.Equal(a.StartedAt) || !t.EndedAt.Equal(a.EndedAt) || a.Status == model.Failed && t.Status != model.Failed || a.Status != model.Failed && t.Status == model.Failed {
				return fmt.Errorf("результат и интервал задачи расходятся с артефактом")
			}
		}
		d.Tasks[t.ID] = t
	case "artifact":
		a := *p.Artifact
		t, ok := d.Tasks[a.TaskID]
		if !ok || t.Status != model.Collecting || t.TypeID != a.TypeID || t.Object.Key() != a.Object.Key() || a.Provenance.Context.NodeID != d.Header.Environment.NodeID || a.Provenance.Context.BootID != d.Header.Environment.BootID {
			return fmt.Errorf("артефакт не соответствует задаче")
		}
		if t.StartedAt == nil || !a.StartedAt.Equal(*t.StartedAt) || (a.Status != model.Stored && a.Status != model.Failed) {
			return fmt.Errorf("неверное начало или исходное состояние артефакта")
		}
		kind, ok := d.artifactType(a.TypeID)
		if !ok || !ValidID(a.ID) {
			return fmt.Errorf("неизвестный тип или неверный ID артефакта")
		}
		expected := "artifacts/" + string(kind.Level) + "/" + a.ID
		if a.RawRef != expected+".raw" && !(a.Status == model.Failed && a.RawRef == expected+".partial") {
			return fmt.Errorf("неверный путь исходного артефакта")
		}
		if _, ok := d.Artifacts[a.ID]; ok {
			return fmt.Errorf("повторный ID артефакта")
		}
		for _, old := range d.Artifacts {
			if old.TaskID == a.TaskID {
				return fmt.Errorf("повторный результат задачи")
			}
		}
		if _, ok := d.References[a.RawRef]; ok {
			return fmt.Errorf("повторная ссылка на файл")
		}
		d.Artifacts[a.ID] = a
		d.References[a.RawRef] = a.SHA256
	case "custody":
		c := *p.Custody
		_, offset := c.Time.Zone()
		if _, ok := d.Artifacts[c.ArtifactID]; !ok || c.Actor == "" || c.Time.IsZero() || offset != 0 || !ValidHash(c.ObservedHash) {
			return fmt.Errorf("неверная запись журнала хранения")
		}
		if c.Operation != "collect" && c.Operation != "store" && c.Operation != "verify" && c.Operation != "read_analysis" {
			return fmt.Errorf("неизвестная операция хранения")
		}
		d.Custody = append(d.Custody, c)
	case "analysis", "report":
		ref := p.Report
		if p.Kind == "analysis" {
			ref = p.Analysis
		}
		if !SafeRelative(ref.Path) || !strings.HasPrefix(ref.Path, "derived/") || !ValidHash(ref.SHA256) {
			return fmt.Errorf("неверная ссылка на производный файл")
		}
		if _, exists := d.References[ref.Path]; exists {
			return fmt.Errorf("производный файл нельзя перезаписать")
		}
		d.References[ref.Path] = ref.SHA256
	}
	return nil
}
func (d *Document) hasObject(o model.ObjectRef) bool {
	for _, v := range d.Header.Environment.Objects {
		if v.Key() == o.Key() {
			return true
		}
	}
	return false
}
func (d *Document) artifactType(id string) (model.ArtifactType, bool) {
	for _, a := range d.Header.Catalog.ArtifactTypes {
		if a.ID == id {
			return a, true
		}
	}
	return model.ArtifactType{}, false
}
