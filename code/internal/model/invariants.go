package model

import (
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

func utc(t time.Time) bool { _, offset := t.Zone(); return !t.IsZero() && offset == 0 }

func (r TimeReference) Validate() error {
	if strings.TrimSpace(r.Reference) == "" || strings.TrimSpace(r.Method) == "" {
		return fmt.Errorf("опорное время и способ оценки должны быть указаны; неизвестное смещение задаётся null")
	}
	for _, value := range []*float64{r.OffsetSeconds, r.UncertaintySeconds} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0)) {
			return fmt.Errorf("оценки времени должны быть конечными")
		}
	}
	if r.UncertaintySeconds != nil && *r.UncertaintySeconds < 0 {
		return fmt.Errorf("погрешность времени не может быть отрицательной")
	}
	return nil
}

func (a Attribution) Validate() error {
	if len(a.Candidates) != len(uniqueStrings(a.Candidates)) {
		return fmt.Errorf("кандидаты атрибуции повторяются")
	}
	for _, id := range a.Candidates {
		if id == "" {
			return fmt.Errorf("пустой кандидат атрибуции")
		}
	}
	switch a.Status {
	case UniqueAttribution:
		if len(a.Candidates) != 1 || a.ContainerID == nil || *a.ContainerID != a.Candidates[0] {
			return fmt.Errorf("unique требует одного кандидата и совпадающий container_id")
		}
	case UnresolvedAttribution:
		if len(a.Candidates) != 0 || a.ContainerID != nil {
			return fmt.Errorf("unresolved не допускает кандидатов и выбранный контейнер")
		}
	case AmbiguousAttribution:
		if len(a.Candidates) < 2 || a.ContainerID != nil {
			return fmt.Errorf("ambiguous требует нескольких кандидатов без выбора контейнера")
		}
	default:
		return fmt.Errorf("неизвестный статус атрибуции")
	}
	return nil
}
func uniqueStrings(values []string) []string {
	result := []string{}
	for _, v := range values {
		if !slices.Contains(result, v) {
			result = append(result, v)
		}
	}
	return result
}
func (f BindingFact) Validate() error {
	if f.SourceArtifactID == "" || f.From.ID == "" || f.To.ID == "" || f.Kind == "" {
		return fmt.Errorf("факт связи требует объекты, тип и источник")
	}
	if f.ValidFrom != nil && !utc(*f.ValidFrom) || f.ValidTo != nil && !utc(*f.ValidTo) {
		return fmt.Errorf("границы связи должны быть UTC")
	}
	if f.ValidFrom != nil && f.ValidTo != nil && f.ValidTo.Before(*f.ValidFrom) {
		return fmt.Errorf("обратный интервал связи")
	}
	pairs := map[RelationKind][2]ObjectKind{EventProcess: {EventObject, ProcessObject}, EventContainer: {EventObject, ContainerObject}, EventPod: {EventObject, PodObject}, EventNode: {EventObject, NodeObject}, ProcessCgroup: {ProcessObject, CgroupObject}, CgroupContainer: {CgroupObject, ContainerObject}, ContainerPod: {ContainerObject, PodObject}, ContainerNode: {ContainerObject, NodeObject}, PodNamespace: {PodObject, NamespaceObject}, ContainerImage: {ContainerObject, ImageObject}}
	pair, ok := pairs[f.Kind]
	if !ok || f.From.Kind != pair[0] || f.To.Kind != pair[1] {
		return fmt.Errorf("недопустимый тип связи или типы её концов")
	}
	return nil
}
func (t CollectionTask) Validate() error {
	if t.ID == "" || t.TypeID == "" || t.Object.ID == "" || t.Object.NodeID == "" || t.TimeoutSeconds <= 0 {
		return fmt.Errorf("задача требует идентификаторы и положительный таймаут")
	}
	if t.Priority.Rank < 1 || t.Priority.Rank > 15 || (t.Priority.Secondary != 0 && t.Priority.Secondary != 1) || t.Priority.TypeID != t.TypeID || t.Priority.ObjectID != t.Object.Key() {
		return fmt.Errorf("некорректный ключ приоритета задачи")
	}
	if !slices.Contains([]TaskStatus{Planned, Skipped, Collecting, Failed, Stored, Verified, Corrupted, Analyzed}, t.Status) {
		return fmt.Errorf("неизвестное состояние задачи")
	}
	if t.Status == Skipped || t.Status == Failed {
		if t.Reason == "" {
			return fmt.Errorf("пропуск или ошибка требуют причину")
		}
	}
	switch t.Status {
	case Planned, Skipped:
		if t.StartedAt != nil || t.EndedAt != nil || t.ArtifactID != nil {
			return fmt.Errorf("не начатая задача не имеет интервала исполнения")
		}
	case Collecting:
		if t.StartedAt == nil || !utc(*t.StartedAt) || t.EndedAt != nil || t.ArtifactID != nil {
			return fmt.Errorf("некорректный интервал выполняемой задачи")
		}
	default:
		if t.StartedAt == nil || t.EndedAt == nil || !utc(*t.StartedAt) || !utc(*t.EndedAt) || t.EndedAt.Before(*t.StartedAt) {
			return fmt.Errorf("завершённая задача требует корректный интервал UTC")
		}
	}
	if slices.Contains([]TaskStatus{Stored, Verified, Corrupted, Analyzed}, t.Status) && (t.ArtifactID == nil || *t.ArtifactID == "") {
		return fmt.Errorf("сохранённая задача требует artifact_id")
	}
	return nil
}
func (a Artifact) Validate() error {
	if a.ID == "" || a.TaskID == "" || a.TypeID == "" || a.Object.ID == "" || a.Size < 0 {
		return fmt.Errorf("артефакт требует идентификаторы и неотрицательный размер")
	}
	if a.RawRef == "" || a.RawRef == "." || strings.ContainsAny(a.RawRef, "\\\x00\r\n") || path.IsAbs(a.RawRef) || path.Clean(a.RawRef) != a.RawRef || a.RawRef == ".." || strings.HasPrefix(a.RawRef, "../") {
		return fmt.Errorf("raw_ref должен быть нормализованным путём внутри сессии")
	}
	if a.HashAlgorithm != "SHA-256" || !sha256Hex.MatchString(a.SHA256) {
		return fmt.Errorf("требуется SHA-256 в нижнем шестнадцатеричном регистре")
	}
	if !utc(a.StartedAt) || !utc(a.EndedAt) || a.EndedAt.Before(a.StartedAt) {
		return fmt.Errorf("некорректный интервал сбора UTC")
	}
	if !slices.Contains([]TaskStatus{Stored, Verified, Corrupted, Analyzed, Failed}, a.Status) {
		return fmt.Errorf("статус сохранённого артефакта некорректен")
	}
	if a.Status == Failed && len(a.Provenance.Limitations) == 0 {
		return fmt.Errorf("частичный артефакт требует объяснения неполноты")
	}
	if !slices.Contains([]IntegrityStatus{Unchecked, IntegrityOK, IntegrityCorrupted}, a.Integrity.Status) {
		return fmt.Errorf("неизвестное состояние целостности")
	}
	if a.Integrity.Status != Unchecked && (a.Integrity.CheckedAt == nil || !utc(*a.Integrity.CheckedAt)) {
		return fmt.Errorf("проверенная целостность требует время проверки UTC")
	}
	p := a.Provenance
	if c := p.Consistency; c != nil {
		if !slices.Contains([]string{"no_change_detected", "changed", "incomplete", "not_checked"}, c.Status) ||
			c.Retries < 0 || c.Retries > 1 || c.DurationUS != a.EndedAt.Sub(a.StartedAt).Microseconds() {
			return fmt.Errorf("некорректный результат проверки согласованности")
		}
		for name, count := range c.Changes {
			if name == "" || count <= 0 {
				return fmt.Errorf("некорректный счётчик изменений")
			}
		}
		if c.Status != "incomplete" && (c.Status == "changed") != (len(c.Changes) > 0) {
			return fmt.Errorf("статус не соответствует зарегистрированным изменениям")
		}
	}
	if err := p.TimeReference.Validate(); err != nil {
		return err
	}
	if p.Source == "" || p.Method == "" || p.Representation == "" || p.Collector == "" || p.ToolVersion == "" || p.Context.NodeID == "" || p.Context.BootID == "" {
		return fmt.Errorf("не заполнены обязательные поля происхождения")
	}
	for _, v := range []OptionalID{p.Context.ContainerID, p.Context.PodUID, p.Context.Namespace, p.Context.ImageDigest} {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	return nil
}
func (p ManifestPayload) Validate() error {
	count := 0
	for _, ok := range []bool{p.Task != nil, p.Artifact != nil, p.Custody != nil, p.Report != nil, p.Analysis != nil} {
		if ok {
			count++
		}
	}
	if count != 1 {
		return fmt.Errorf("payload должен содержать ровно одну запись")
	}
	switch p.Kind {
	case "task":
		if p.Task == nil {
			return fmt.Errorf("kind не соответствует task")
		}
		return p.Task.Validate()
	case "artifact":
		if p.Artifact == nil {
			return fmt.Errorf("kind не соответствует artifact")
		}
		return p.Artifact.Validate()
	case "custody":
		if p.Custody == nil {
			return fmt.Errorf("kind не соответствует custody")
		}
	case "report":
		if p.Report == nil {
			return fmt.Errorf("kind не соответствует report")
		}
	case "analysis":
		if p.Analysis == nil {
			return fmt.Errorf("kind не соответствует analysis")
		}
	default:
		return fmt.Errorf("неизвестный kind манифеста")
	}
	return nil
}
