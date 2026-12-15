package config

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"nir.local/forensics/internal/model"
)

func fixture[T any](t *testing.T, name string) T {
	t.Helper()
	v, err := Load[T](filepath.Join("..", "..", "configs", name))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func clone[T any](t *testing.T, v T) T {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var result T
	if err = json.Unmarshal(b, &result); err != nil {
		t.Fatal(err)
	}
	return result
}
func pointer(s string) *string { return &s }

func TestExamplesAndCompleteCatalog(t *testing.T) {
	for _, name := range []string{"descriptor.docker.yaml", "descriptor.docker.json", "descriptor.k3s.yaml"} {
		if err := ValidateDescriptor(fixture[model.CollectionDescriptor](t, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	c := fixture[model.Catalog](t, "catalog.yaml")
	if err := ValidateCatalog(c); err != nil {
		t.Fatal(err)
	}
	expected := map[string]int{"host.proc": 1, "ctr.net": 1, "ctr.upper": 3, "ctr.inspect": 5, "pod.spec": 5, "ctr.logs": 6, "k8s.events": 7, "host.audit": 9, "k8s.audit": 10, "net.dns": 11, "img.meta": 13, "img.registry": 13, "k8s.objects": 14}
	if len(c.ArtifactTypes) != len(expected) {
		t.Fatal("состав каталога изменился")
	}
	levels := map[model.Level]bool{}
	for _, a := range c.ArtifactTypes {
		rank, ok := expected[a.ID]
		if !ok || rank != a.VolatilityRank {
			t.Fatalf("неожиданный тип/ранг %s", a.ID)
		}
		levels[a.Level] = true
	}
	if len(levels) != 5 {
		t.Fatal("каталог не покрывает пять уровней")
	}
	if err := ValidateProfiles(fixture[model.Profiles](t, "profiles.yaml"), c); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRules(fixture[model.RuleSet](t, "rules.yaml")); err != nil {
		t.Fatal(err)
	}
}

func TestRejectDescriptorSemantics(t *testing.T) {
	base := fixture[model.CollectionDescriptor](t, "descriptor.k3s.yaml")
	cases := map[string]func(*model.CollectionDescriptor){
		"version":        func(d *model.CollectionDescriptor) { d.FormatVersion = "2" },
		"two scopes":     func(d *model.CollectionDescriptor) { d.Scope.Node = pointer("node") },
		"empty scope":    func(d *model.CollectionDescriptor) { d.Scope = model.ScopeExpr{} },
		"empty selector": func(d *model.CollectionDescriptor) { d.Scope.Namespace = pointer("") },
		"bad namespace":  func(d *model.CollectionDescriptor) { d.Scope.Namespace = pointer("Uppercase") },
		"bad pod": func(d *model.CollectionDescriptor) {
			d.Scope.Namespace = nil
			d.Scope.Pod = &model.NamespacedName{Namespace: "shop", Name: "bad name"}
			d.Scope.Primary = nil
		},
		"bad primary pod":  func(d *model.CollectionDescriptor) { d.Scope.Primary.Pod = pointer("bad/name") },
		"relative storage": func(d *model.CollectionDescriptor) { d.Storage = "../data" },
		"unclean path":     func(d *model.CollectionDescriptor) { d.Storage = "/srv/../data" },
		"unknown incident": func(d *model.CollectionDescriptor) { d.IncidentTypes = []model.IncidentClass{"other"} },
		"duplicate incident": func(d *model.CollectionDescriptor) {
			d.IncidentTypes = []model.IncidentClass{model.RuntimeIncident, model.RuntimeIncident}
		},
		"ambiguous primary":     func(d *model.CollectionDescriptor) { d.Scope.Primary.Container = pointer("container") },
		"primary outside scope": func(d *model.CollectionDescriptor) { d.Scope.Primary.Namespace = pointer("other") },
		"URL credentials": func(d *model.CollectionDescriptor) {
			d.Access.ContainerdSocket = "http://user:SECRET_SENTINEL@localhost"
		},
		"no kubeconfig": func(d *model.CollectionDescriptor) { d.Access.Kubeconfig = "" },
		"unknown audit": func(d *model.CollectionDescriptor) { d.KubeAuditLevel = "full" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := clone(t, base)
			mutate(&v)
			if err := ValidateDescriptor(v); err == nil {
				t.Fatal("принят некорректный дескриптор")
			}
		})
	}
}

func TestRejectCatalogAndProfiles(t *testing.T) {
	base := fixture[model.Catalog](t, "catalog.yaml")
	cases := map[string]func(*model.Catalog){
		"missing type":        func(c *model.Catalog) { c.ArtifactTypes = c.ArtifactTypes[1:] },
		"duplicate":           func(c *model.Catalog) { c.ArtifactTypes = append(c.ArtifactTypes, c.ArtifactTypes[0]) },
		"changed rank":        func(c *model.Catalog) { c.ArtifactTypes[0].VolatilityRank = 2 },
		"changed level":       func(c *model.Catalog) { c.ArtifactTypes[0].Level = model.ImageLevel },
		"changed granularity": func(c *model.Catalog) { c.ArtifactTypes[0].Granularity = model.ImageObject },
		"zero timeout":        func(c *model.Catalog) { c.ArtifactTypes[0].TimeoutSeconds = 0 },
		"no source":           func(c *model.Catalog) { c.ArtifactTypes[0].Source = "" },
		"source credentials":  func(c *model.Catalog) { c.ArtifactTypes[0].Source = "https://user:SECRET_SENTINEL@registry.example" },
		"unknown privilege":   func(c *model.Catalog) { c.ArtifactTypes[0].Privileges = []model.Privilege{"admin"} },
		"no alternatives":     func(c *model.Catalog) { c.ArtifactTypes[0].Alternatives = nil },
		"unknown cap":         func(c *model.Catalog) { c.ArtifactTypes[0].Alternatives[0].Capabilities = []model.Capability{"criu"} },
		"unknown platform":    func(c *model.Catalog) { c.ArtifactTypes[0].Platforms = []model.Platform{"windows"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := clone(t, base)
			mutate(&v)
			if err := ValidateCatalog(v); err == nil {
				t.Fatal("принят некорректный каталог")
			}
		})
	}
	p := fixture[model.Profiles](t, "profiles.yaml")
	p.Base = append(p.Base, "missing.type")
	if err := ValidateProfiles(p, base); err == nil {
		t.Fatal("неизвестная ссылка принята")
	}
	p = fixture[model.Profiles](t, "profiles.yaml")
	p.Base = p.Base[1:]
	if err := ValidateProfiles(p, base); err == nil {
		t.Fatal("сокращён базовый набор")
	}
	p = fixture[model.Profiles](t, "profiles.yaml")
	p.Profiles = p.Profiles[1:]
	if err := ValidateProfiles(p, base); err == nil {
		t.Fatal("пропущен профиль класса")
	}
}

func TestRuleSchema(t *testing.T) {
	base := fixture[model.RuleSet](t, "rules.yaml")
	cases := map[string]func(*model.RuleSet){
		"sequence":            func(s *model.RuleSet) { s.Rules[0].Kind = "sequence" },
		"threshold":           func(s *model.RuleSet) { s.Rules[0].Kind = "threshold" },
		"unknown operator":    func(s *model.RuleSet) { s.Rules[0].Condition.Op = "execute" },
		"no value":            func(s *model.RuleSet) { s.Rules[0].Condition.Value = nil },
		"object value":        func(s *model.RuleSet) { s.Rules[0].Condition.Value = json.RawMessage(`{}`) },
		"wrong contains type": func(s *model.RuleSet) { s.Rules[0].Condition.Op = "contains" },
		"mixed union": func(s *model.RuleSet) {
			s.Rules[0].Condition.All = []model.Condition{{Field: "configuration.x", Op: "eq", Value: json.RawMessage(`1`)}}
		},
		"wrong field domain":   func(s *model.RuleSet) { s.Rules[1].Condition.Field = "configuration.privileged" },
		"unknown static field": func(s *model.RuleSet) { s.Rules[0].Condition.Field = "configuration.privileegd" },
		"unknown event field":  func(s *model.RuleSet) { s.Rules[1].Condition.Field = "event.actoin" },
		"unknown attribute":    func(s *model.RuleSet) { s.Rules[1].Condition.Field = "event.attributes.unsupported" },
		"bad severity":         func(s *model.RuleSet) { s.Rules[0].Severity = "urgent" },
		"duplicate ID":         func(s *model.RuleSet) { s.Rules[1].ID = s.Rules[0].ID },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := clone(t, base)
			mutate(&v)
			if err := ValidateRules(v); err == nil {
				t.Fatal("принято некорректное правило")
			}
		})
	}
	_, err := Decode[model.RuleSet]([]byte(`{"format_version":"1","rules":[],"window":60}`), ".json")
	if err == nil {
		t.Fatal("неизвестное поле принято")
	}
	valid := clone(t, base)
	valid.Rules[0].Condition = model.Condition{All: []model.Condition{{Field: "configuration.privileged", Op: "eq", Value: json.RawMessage(`true`)}, {Not: &model.Condition{Field: "artifact.type_id", Op: "in", Value: json.RawMessage(`["pod.spec"]`)}}}}
	if err := ValidateRules(valid); err != nil {
		t.Fatal(err)
	}
}
