package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"nir.local/forensics/internal/model"
)

var fieldPath = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
var techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

func ValidateRules(set model.RuleSet) error {
	if err := version(set.FormatVersion); err != nil {
		return err
	}
	if len(set.Rules) == 0 {
		return fmt.Errorf("набор правил пуст")
	}
	seen := map[string]bool{}
	for _, rule := range set.Rules {
		if !identifier.MatchString(rule.ID) || seen[rule.ID] {
			return fmt.Errorf("идентификатор правила некорректен или повторяется")
		}
		seen[rule.ID] = true
		if rule.Kind != model.StaticRule && rule.Kind != model.EventRule {
			return fmt.Errorf("правило %s: поддерживаются только static и event", rule.ID)
		}
		if err := classes(rule.IncidentTypes, false); err != nil {
			return fmt.Errorf("правило %s: %w", rule.ID, err)
		}
		if !slices.Contains([]model.Severity{model.Info, model.Low, model.Medium, model.High, model.Critical}, rule.Severity) || !techniqueID.MatchString(rule.Technique) {
			return fmt.Errorf("правило %s: неверная критичность или техника", rule.ID)
		}
		if err := condition(rule.Condition, rule.Kind, 0); err != nil {
			return fmt.Errorf("правило %s: %w", rule.ID, err)
		}
	}
	return nil
}
func condition(c model.Condition, kind model.RuleKind, depth int) error {
	if depth > 32 {
		return fmt.Errorf("условие слишком глубоко вложено")
	}
	variants := 0
	leaf := c.Field != "" || c.Op != "" || c.Value != nil
	if leaf {
		variants++
	}
	if c.All != nil {
		variants++
	}
	if c.Any != nil {
		variants++
	}
	if c.Not != nil {
		variants++
	}
	if variants != 1 {
		return fmt.Errorf("условие требует ровно один предикат либо all/any/not")
	}
	if c.Not != nil {
		return condition(*c.Not, kind, depth+1)
	}
	if c.All != nil || c.Any != nil {
		children := c.All
		if c.Any != nil {
			children = c.Any
		}
		if len(children) == 0 {
			return fmt.Errorf("логическое условие не может быть пустым")
		}
		for _, child := range children {
			if err := condition(child, kind, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if !fieldPath.MatchString(c.Field) {
		return fmt.Errorf("некорректный путь поля")
	}
	if !RuleFieldSupported(c.Field, kind) {
		return fmt.Errorf("поле не входит в поддерживаемый контракт правил")
	}
	if kind == model.EventRule && !strings.HasPrefix(c.Field, "event.") {
		return fmt.Errorf("событийное правило должно ссылаться на event")
	}
	if kind == model.StaticRule && !strings.HasPrefix(c.Field, "configuration.") && !strings.HasPrefix(c.Field, "artifact.") {
		return fmt.Errorf("статическое правило должно ссылаться на configuration или artifact")
	}
	if c.Value == nil || !json.Valid(c.Value) {
		return fmt.Errorf("предикат требует value")
	}
	var value any
	if err := json.Unmarshal(c.Value, &value); err != nil {
		return fmt.Errorf("значение условия не является конечным JSON-значением")
	}
	scalar := func(v any) bool {
		switch {
		case strings.HasPrefix(c.Field, "configuration."):
			_, ok := v.(bool)
			return ok
		case c.Field == "artifact.size":
			n, ok := v.(float64)
			return ok && n >= 0 && n <= 1<<53-1 && float64(int64(n)) == n
		default:
			_, ok := v.(string)
			return ok
		}
	}
	switch c.Op {
	case "eq", "ne":
		if !scalar(value) {
			return fmt.Errorf("неверный тип или значение для поля правила")
		}
	case "contains":
		if _, ok := value.(string); !ok || !scalar(value) {
			return fmt.Errorf("contains требует строку")
		}
	case "in":
		values, ok := value.([]any)
		if !ok || len(values) == 0 {
			return fmt.Errorf("in требует непустой массив скаляров")
		}
		for _, v := range values {
			if !scalar(v) {
				return fmt.Errorf("элемент in не соответствует типу поля")
			}
		}
	default:
		return fmt.Errorf("неподдерживаемый оператор условия")
	}
	return nil
}

// При добавлении нормализаторов П8 набор прикладных полей расширяется явно.
// Произвольный event.attributes.* не считается поддержкой неизвестного поля.
func RuleFieldSupported(field string, kind model.RuleKind) bool {
	if kind == model.StaticRule {
		return slices.Contains([]string{"configuration.privileged", "configuration.host_pid", "configuration.host_ipc", "configuration.host_network", "artifact.type_id", "artifact.size", "artifact.status", "artifact.sha256", "artifact.provenance.source", "artifact.provenance.representation"}, field)
	}
	if kind == model.EventRule {
		return slices.Contains([]string{"event.id", "event.source_artifact_id", "event.original_time", "event.time", "event.time_quality", "event.level", "event.action", "event.subject", "event.object", "event.ids.node_id", "event.ids.boot_id", "event.ids.pid", "event.ids.start_ticks", "event.ids.cgroup_id", "event.ids.container_id", "event.ids.pod_uid", "event.ids.namespace", "event.ids.image_digest"}, field)
	}
	return false
}
