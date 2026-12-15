package analysis

import (
	"encoding/json"
	"time"

	"nir.local/forensics/internal/model"
)

type podKey struct{ node, boot, namespace, name string }
type podWindow struct {
	UID, Artifact string
	From, Until   time.Time
}
type podHistory map[podKey][]podWindow

// На одноузловом k3s API, аудит и сборщик используют одни часы.
// Сравниваем исходные метки до поправки UTC. Отбрасываем неполную
// секунду создания и время получения ответа API.
func (h podHistory) observe(a model.Artifact, raw []byte) {
	var p struct {
		Kind     string
		Metadata struct {
			UID, Name, Namespace string
			CreationTimestamp    time.Time
			DeletionTimestamp    *time.Time
		}
	}
	if json.Unmarshal(raw, &p) != nil || p.Kind != "Pod" {
		return
	}
	m := p.Metadata
	k := podKey{a.Object.NodeID, a.Provenance.Context.BootID, m.Namespace, m.Name}
	if k.node == "" || k.boot == "" || k.namespace == "" || k.name == "" || m.UID == "" || m.UID != a.Object.ID ||
		a.Object.Namespace == nil || *a.Object.Namespace != m.Namespace || m.CreationTimestamp.IsZero() || m.DeletionTimestamp != nil {
		return
	}
	from := m.CreationTimestamp.UTC().Truncate(time.Second).Add(time.Second)
	if !from.Before(a.StartedAt) {
		return
	}
	h[k] = append(h[k], podWindow{m.UID, a.ID, from, a.StartedAt.UTC()})
}

// Разрешение выполняется после чтения всех проверенных источников,
// чтобы порядок UUID артефактов не влиял на выбор пода.
func (b *builder) resolvePod(h podHistory, a model.Artifact, e *model.Event) {
	if e.IDs["pod_uid"] != "" || string(e.Attributes["resource"]) != `"pods"` || e.Time == nil {
		return
	}
	windows := h[podKey{a.Object.NodeID, a.Provenance.Context.BootID, e.IDs["namespace"], e.Object}]
	if len(windows) == 0 {
		return
	}
	var received time.Time
	if json.Unmarshal(e.Attributes["request_received"], &received) != nil || received.IsZero() {
		return
	}
	stage, err := time.Parse(time.RFC3339Nano, e.OriginalTime)
	if err != nil || stage.Before(received) {
		return
	}
	var match podWindow
	for _, w := range windows {
		if received.Before(w.From) || !stage.Before(w.Until) {
			continue
		}
		if match.UID != "" && match.UID != w.UID {
			e.Attributes["pod_resolution"] = json.RawMessage(`"ambiguous"`)
			return
		}
		match = w
	}
	if match.UID == "" {
		return
	}
	e.IDs["pod_uid"] = match.UID
	e.Attributes["pod_resolution"] = json.RawMessage(`"interval"`)
	e.Attributes["pod_evidence"], _ = json.Marshal(map[string]any{"artifact_id": match.Artifact, "from": match.From, "until": match.Until})
	b.link(a, model.EventPod, ref(a, model.EventObject, e.ID), ref(a, model.PodObject, match.UID), e.Time)
}
