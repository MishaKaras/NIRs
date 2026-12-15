package coordinator

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
)

func fixtures(t *testing.T) (model.Catalog, model.Profiles) {
	t.Helper()
	base := filepath.Join("..", "..", "configs")
	c, e := config.Load[model.Catalog](filepath.Join(base, "catalog.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	p, e := config.Load[model.Profiles](filepath.Join(base, "profiles.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	return c, p
}
func ids(types []model.ArtifactType) []string {
	r := []string{}
	for _, a := range types {
		r = append(r, a.ID)
	}
	return r
}
func TestSelectionAndUnion(t *testing.T) {
	c, p := fixtures(t)
	if got := len(SelectTypes(model.CollectionDescriptor{}, c, p)); got != 13 {
		t.Fatalf("полный профиль: %d", got)
	}
	for _, class := range model.IncidentClasses {
		selected := ids(SelectTypes(model.CollectionDescriptor{IncidentTypes: []model.IncidentClass{class}}, c, p))
		for _, id := range p.Base {
			if !slices.Contains(selected, id) {
				t.Fatalf("%s не содержит базовый %s", class, id)
			}
		}
	}
	selected := ids(SelectTypes(model.CollectionDescriptor{IncidentTypes: []model.IncidentClass{model.ImageIncident, model.ControlPlaneIncident}}, c, p))
	expected := []string{"host.proc", "ctr.inspect", "pod.spec", "k8s.events", "img.meta", "img.registry", "ctr.upper", "k8s.audit", "k8s.objects"}
	slices.Sort(selected)
	slices.Sort(expected)
	if !slices.Equal(selected, expected) {
		t.Fatalf("объединение профилей: %v", selected)
	}
}
func TestTaskOrderAndApplicability(t *testing.T) {
	c, p := fixtures(t)
	types := SelectTypes(model.CollectionDescriptor{}, c, p)
	objects := []model.ObjectRef{{Kind: model.ContainerObject, ID: "second", NodeID: "node"}, {Kind: model.ContainerObject, ID: "first", NodeID: "node"}, {Kind: model.NodeObject, ID: "node", NodeID: "node"}, {Kind: model.ImageObject, ID: "one-image", NodeID: "node"}}
	primary := objects[1]
	plan, err := BuildTasks(types, objects, &primary, model.Docker)
	if err != nil {
		t.Fatal(err)
	}
	// 1 proc, 1 audit, 2 image types, 4 container types по двум контейнерам.
	if len(plan.Tasks) != 12 || len(plan.ExcludedTypes) != 5 {
		t.Fatalf("неверная гранулярность: %d задач, %d неприменимых", len(plan.Tasks), len(plan.ExcludedTypes))
	}
	if plan.Tasks[0].TypeID != "ctr.net" || plan.Tasks[0].Object.ID != "first" {
		t.Fatal("первичная цель не первая внутри ранга")
	}
	lastRank := 0
	seen := map[string]bool{}
	for _, task := range plan.Tasks {
		if task.Priority.Rank < lastRank {
			t.Fatal("ранги убывают")
		}
		lastRank = task.Priority.Rank
		if seen[task.ID] {
			t.Fatal("повторная задача")
		}
		seen[task.ID] = true
		if task.Status != model.Planned {
			t.Fatal("план выдаёт задачу за выполненную")
		}
		if err := task.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	reversed := slices.Clone(objects)
	slices.Reverse(reversed)
	typesReversed := slices.Clone(types)
	slices.Reverse(typesReversed)
	again, err := BuildTasks(typesReversed, reversed, &primary, model.Docker)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(plan)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("порядок зависит от входного перечисления")
	}
	if _, err := BuildTasks(types, nil, nil, model.Docker); err == nil {
		t.Fatal("пустая область принята")
	}
	if _, err := BuildTasks(types, append(objects, objects[0]), nil, model.Docker); err == nil {
		t.Fatal("дубликат объекта принят")
	}
	outside := model.ObjectRef{Kind: model.ContainerObject, ID: "absent", NodeID: "node"}
	if _, err := BuildTasks(types, objects, &outside, model.Docker); err == nil {
		t.Fatal("первичная цель вне области принята")
	}
}
func TestAlternativeRequirements(t *testing.T) {
	c, _ := fixtures(t)
	var inspect model.ArtifactType
	for _, a := range c.ArtifactTypes {
		if a.ID == "ctr.inspect" {
			inspect = a
		}
	}
	priv := map[model.Privilege]bool{model.RuntimeSocket: true}
	for _, cap := range []model.Capability{model.DockerAPI, model.CRI} {
		if !RequirementsMet(inspect, map[model.Capability]bool{cap: true}, priv) {
			t.Fatalf("потребованы оба runtime вместо альтернативы: %s", cap)
		}
	}
	if RequirementsMet(inspect, nil, priv) || RequirementsMet(inspect, map[model.Capability]bool{model.DockerAPI: true}, nil) {
		t.Fatal("недостающие условия выданы за доступность")
	}
}
