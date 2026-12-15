// Package coordinator содержит выбор профилей и чистую функцию очереди.
// Разведка живой среды и исполнение очереди относятся к П5.
package coordinator

import (
	"fmt"
	"slices"
	"sort"

	"nir.local/forensics/internal/model"
)

func SelectTypes(d model.CollectionDescriptor, c model.Catalog, p model.Profiles) []model.ArtifactType {
	selected := map[string]bool{}
	for _, id := range p.Base {
		selected[id] = true
	}
	if len(d.IncidentTypes) == 0 {
		for _, a := range c.ArtifactTypes {
			selected[a.ID] = true
		}
	} else {
		for _, profile := range p.Profiles {
			if slices.Contains(d.IncidentTypes, profile.IncidentType) {
				for _, id := range profile.ArtifactTypes {
					selected[id] = true
				}
			}
		}
	}
	result := []model.ArtifactType{}
	for _, a := range c.ArtifactTypes {
		if selected[a.ID] {
			result = append(result, a)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].VolatilityRank != result[j].VolatilityRank {
			return result[i].VolatilityRank < result[j].VolatilityRank
		}
		return result[i].ID < result[j].ID
	})
	return result
}

type Plan struct {
	Tasks         []model.CollectionTask `json:"tasks"`
	ExcludedTypes []model.ExcludedType   `json:"excluded_types"`
}

// BuildTasks принимает уже разрешённую область, не обращается к runtime.
// Доступность источников проверяется исполнителем, а не превращается в неприменимость.
func BuildTasks(types []model.ArtifactType, objects []model.ObjectRef, primary *model.ObjectRef, platform model.Platform) (Plan, error) {
	result := Plan{Tasks: []model.CollectionTask{}, ExcludedTypes: []model.ExcludedType{}}
	if platform != model.Docker && platform != model.K3s {
		return result, fmt.Errorf("неизвестная платформа")
	}
	if len(objects) == 0 {
		return result, fmt.Errorf("пустая область сбора")
	}
	seen := map[string]bool{}
	for _, o := range objects {
		if o.ID == "" || o.NodeID == "" || !slices.Contains([]model.ObjectKind{model.ContainerObject, model.PodObject, model.NodeObject, model.ClusterObject, model.ImageObject}, o.Kind) {
			return result, fmt.Errorf("область содержит некорректный объект")
		}
		if seen[o.Key()] {
			return result, fmt.Errorf("область содержит повторный объект")
		}
		seen[o.Key()] = true
	}
	if primary != nil && !seen[primary.Key()] {
		return result, fmt.Errorf("первичная цель отсутствует в области")
	}
	typeSeen := map[string]bool{}
	for _, a := range types {
		if typeSeen[a.ID] {
			return result, fmt.Errorf("повторный тип в очереди")
		}
		typeSeen[a.ID] = true
		if !slices.Contains(a.Platforms, platform) {
			result.ExcludedTypes = append(result.ExcludedTypes, model.ExcludedType{TypeID: a.ID, Applicability: model.NotApplicable, Reason: "тип неприменим к платформе"})
			continue
		}
		found := false
		for _, o := range objects {
			if o.Kind != a.Granularity {
				continue
			}
			found = true
			secondary := 1
			if primary != nil && o.Key() == primary.Key() {
				secondary = 0
			}
			result.Tasks = append(result.Tasks, model.CollectionTask{ID: a.ID + ":" + o.Key(), TypeID: a.ID, Object: o, Status: model.Planned, TimeoutSeconds: a.TimeoutSeconds, Priority: model.PriorityKey{Rank: a.VolatilityRank, Secondary: secondary, TypeID: a.ID, ObjectID: o.Key()}})
		}
		if !found {
			result.ExcludedTypes = append(result.ExcludedTypes, model.ExcludedType{TypeID: a.ID, Applicability: model.NotApplicable, Reason: "в разрешённой области нет объекта требуемой гранулярности"})
		}
	}
	if len(result.Tasks) == 0 {
		return result, fmt.Errorf("для области не создано ни одной задачи")
	}
	sort.Slice(result.Tasks, func(i, j int) bool {
		a, b := result.Tasks[i].Priority, result.Tasks[j].Priority
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		if a.Secondary != b.Secondary {
			return a.Secondary < b.Secondary
		}
		if a.TypeID != b.TypeID {
			return a.TypeID < b.TypeID
		}
		return a.ObjectID < b.ObjectID
	})
	sort.Slice(result.ExcludedTypes, func(i, j int) bool { return result.ExcludedTypes[i].TypeID < result.ExcludedTypes[j].TypeID })
	return result, nil
}

// RequirementsMet требует общие привилегии и любой полный альтернативный набор.
func RequirementsMet(a model.ArtifactType, capabilities map[model.Capability]bool, privileges map[model.Privilege]bool) bool {
	for _, p := range a.Privileges {
		if !privileges[p] {
			return false
		}
	}
	for _, alt := range a.Alternatives {
		ready := true
		for _, c := range alt.Capabilities {
			if !capabilities[c] {
				ready = false
			}
		}
		for _, p := range alt.Privileges {
			if !privileges[p] {
				ready = false
			}
		}
		if ready {
			return true
		}
	}
	return false
}
