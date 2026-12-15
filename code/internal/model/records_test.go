package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func ptr(s string) *string { return &s }
func TestPublicDescriptorCannotCarryAccess(t *testing.T) {
	d := CollectionDescriptor{FormatVersion: FormatVersion, Access: Access{Kubeconfig: "/SECRET_SENTINEL/key", RegistryCredentialsFile: "/SECRET_SENTINEL/registry"}}
	header := SessionHeader{FormatVersion: FormatVersion, Descriptor: d.Public()}
	report := Report{FormatVersion: FormatVersion, Descriptor: d.Public()}
	for _, v := range []any{header, report} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "SECRET_SENTINEL") || strings.Contains(string(b), `"access"`) {
			t.Fatal("access попал в сохраняемый контракт")
		}
	}
	d.Scope.Namespace = ptr("original")
	d.IncidentTypes = []IncidentClass{RuntimeIncident}
	public := d.Public()
	*d.Scope.Namespace = "changed"
	d.IncidentTypes[0] = EscapeIncident
	if *public.Scope.Namespace != "original" || public.IncidentTypes[0] != RuntimeIncident {
		t.Fatal("снимок дескриптора изменился вместе с входом")
	}
}
func TestExplicitUnknownAndInapplicable(t *testing.T) {
	for _, state := range []ValueState{Unknown, Inapplicable} {
		v := OptionalID{State: state, Reason: "объяснение"}
		if err := v.Validate(); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		if !strings.Contains(string(b), `"value":null`) {
			t.Fatal("отсутствующее значение не обозначено явно")
		}
	}
	cases := []OptionalID{{State: Known}, {State: Unknown, Value: ptr("id"), Reason: "нельзя"}, {State: Inapplicable}, {State: "other"}}
	for _, v := range cases {
		if err := v.Validate(); err == nil {
			t.Fatal("неверное необязательное значение принято")
		}
	}
}
func TestAttributionCannotChooseFirstCandidate(t *testing.T) {
	valid := []Attribution{{Status: UnresolvedAttribution}, {Status: UniqueAttribution, ContainerID: ptr("one"), Candidates: []string{"one"}}, {Status: AmbiguousAttribution, Candidates: []string{"one", "two"}}}
	for _, v := range valid {
		if err := v.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	invalid := []Attribution{{Status: UniqueAttribution, Candidates: []string{"one", "two"}, ContainerID: ptr("one")}, {Status: AmbiguousAttribution, Candidates: []string{"one", "two"}, ContainerID: ptr("one")}, {Status: UnresolvedAttribution, ContainerID: ptr("one")}, {Status: UniqueAttribution, Candidates: []string{"one", "one"}, ContainerID: ptr("one")}}
	for _, v := range invalid {
		if err := v.Validate(); err == nil {
			t.Fatal("неверная атрибуция принята")
		}
	}
}
func TestRatioUndefinedAndBounds(t *testing.T) {
	r, err := NewRatio(0, 0)
	if err != nil || r.Value != nil {
		t.Fatal("пустой знаменатель превращён в число")
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"value":null`) {
		t.Fatal("доля без знаменателя не сериализована как null")
	}
	if _, err := NewRatio(1, 0); err == nil {
		t.Fatal("некорректные счётчики приняты")
	}
	r, err = NewRatio(1, 2)
	if err != nil || r.Value == nil || *r.Value != 0.5 {
		t.Fatal("неверная доля")
	}
}
func TestObjectIdentityHasNoConcatenationCollision(t *testing.T) {
	a := ObjectRef{Kind: ContainerObject, NodeID: "a:b", ID: "c"}
	b := ObjectRef{Kind: ContainerObject, NodeID: "a", ID: "b:c"}
	if a.Key() == b.Key() {
		t.Fatal("коллизия контекстных идентификаторов")
	}
	a = ObjectRef{Kind: PodObject, NodeID: "node", ID: "same-name", Namespace: ptr("first")}
	b = a
	b.Namespace = ptr("second")
	if a.Key() == b.Key() {
		t.Fatal("потеряно пространство имён")
	}
}
func TestBindingIntervalDoesNotInventHistory(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	earlier := now.Add(-time.Second)
	fact := BindingFact{From: ObjectRef{ID: "group", Kind: CgroupObject}, To: ObjectRef{ID: "container", Kind: ContainerObject}, Kind: CgroupContainer, SourceArtifactID: "source"}
	if err := fact.Validate(); err != nil {
		t.Fatal(err)
	}
	fact.ValidFrom = &now
	fact.ValidTo = &earlier
	if err := fact.Validate(); err == nil {
		t.Fatal("обратный интервал принят")
	}
	fact.ValidFrom = nil
	fact.ValidTo = nil
	fact.Kind = "parent_of"
	if err := fact.Validate(); err == nil {
		t.Fatal("неподдерживаемое родство процессов принято")
	}
}
func TestArtifactAnalysisAndIntegrityAreIndependent(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	unknown := OptionalID{State: Unknown, Reason: "не установлено"}
	a := Artifact{ID: "artifact", TaskID: "task", TypeID: "ctr.inspect", Object: ObjectRef{ID: "container"}, RawRef: "artifacts/container/data.json", HashAlgorithm: "SHA-256", SHA256: strings.Repeat("a", 64), StartedAt: now, EndedAt: now, Status: Analyzed, Integrity: IntegrityCheck{Status: IntegrityCorrupted, CheckedAt: &now, Reason: "несовпадение"}, Provenance: Provenance{Source: "runtime", Representation: "http_body", Method: "GET", Collector: "inspect", ToolVersion: "version", Context: ContainerContext{NodeID: "node", BootID: "boot", ContainerID: unknown, PodUID: unknown, Namespace: unknown, ImageDigest: unknown}}}
	a.Provenance.TimeReference = TimeReference{Reference: "UTC узла", Method: "смещение неизвестно"}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Status != Analyzed || a.Integrity.Status != IntegrityCorrupted {
		t.Fatal("анализ отменил результат проверки целостности")
	}
	for _, ref := range []string{"../outside", "/etc/passwd", "a/../../outside", ".", `..\outside`} {
		v := a
		v.RawRef = ref
		if err := v.Validate(); err == nil {
			t.Fatal("выход за сессию разрешён")
		}
	}
	payload := ManifestPayload{Kind: "artifact", Artifact: &a, Task: &CollectionTask{}}
	if err := payload.Validate(); err == nil {
		t.Fatal("неоднозначный payload принят")
	}
}
func TestSkippedRequiresReasonAndDiffersFromInapplicable(t *testing.T) {
	o := ObjectRef{Kind: NodeObject, ID: "node", NodeID: "node"}
	task := CollectionTask{ID: "task", TypeID: "host.audit", Object: o, Status: Skipped, TimeoutSeconds: 5, Priority: PriorityKey{Rank: 9, Secondary: 1, TypeID: "host.audit", ObjectID: o.Key()}}
	if err := task.Validate(); err == nil {
		t.Fatal("пропуск без причины принят")
	}
	task.Reason = "источник недоступен"
	task.MissingCapabilities = []Capability{Auditd}
	if err := task.Validate(); err != nil {
		t.Fatal(err)
	}
	task.Status = TaskStatus(NotApplicable)
	if err := task.Validate(); err == nil {
		t.Fatal("неприменимость подменяет состояние задачи")
	}
}
