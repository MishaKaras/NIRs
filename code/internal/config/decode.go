// Package config загружает закрытые версионированные конфигурации без побочных действий.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const MaxConfigBytes = 1 << 20
const maxDepth = 64
const maxNodes = 100000

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

func Load[T any](filename string) (T, error) {
	var zero T
	file, err := os.Open(filename)
	if err != nil {
		return zero, fmt.Errorf("не удалось открыть конфигурацию: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxConfigBytes+1))
	if err != nil {
		return zero, fmt.Errorf("не удалось прочитать конфигурацию: %w", err)
	}
	value, err := Decode[T](data, strings.ToLower(filepath.Ext(filename)))
	if err != nil {
		return zero, fmt.Errorf("конфигурация %s: %w", filename, err)
	}
	return value, nil
}

// Decode не приводит строки к bool/int. YAML сначала проверяется как дерево,
// затем переводится в JSON-типы и декодируется в закрытую структуру.
func Decode[T any](data []byte, format string) (T, error) {
	var value T
	if len(data) > MaxConfigBytes {
		return value, fmt.Errorf("размер конфигурации превышает %d байт", MaxConfigBytes)
	}
	if !utf8.Valid(data) {
		return value, fmt.Errorf("требуется корректный UTF-8")
	}
	switch format {
	case ".json":
		if !json.Valid(data) {
			return value, fmt.Errorf("некорректный JSON")
		}
	case ".yaml", ".yml":
	default:
		return value, fmt.Errorf("поддерживаются только .yaml, .yml и .json")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return value, fmt.Errorf("ошибка синтаксиса YAML/JSON")
	}
	if len(root.Content) != 1 {
		return value, fmt.Errorf("требуется один непустой документ")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return value, fmt.Errorf("несколько документов не допускаются")
	}
	nodes := 0
	parsed, err := jsonValue(root.Content[0], 0, &nodes)
	if err != nil {
		return value, err
	}
	if _, ok := parsed.(map[string]any); !ok {
		return value, fmt.Errorf("корень документа должен быть объектом")
	}
	if err := exactFields(parsed, reflect.TypeOf((*T)(nil)).Elem()); err != nil {
		return value, err
	}
	normalized, err := json.Marshal(parsed)
	if err != nil {
		return value, fmt.Errorf("неподдерживаемое числовое значение")
	}
	typed := json.NewDecoder(bytes.NewReader(normalized))
	typed.DisallowUnknownFields()
	if err := typed.Decode(&value); err != nil {
		// Ошибка не должна отражать значение неизвестного поля (в нём может быть секрет).
		return value, fmt.Errorf("поля или типы не соответствуют закрытой схеме: %s", safeTypeError(err))
	}
	return value, nil
}

// encoding/json сопоставляет имена без учёта регистра. Закрытый формат
// разрешает только точные json-имена, включая вложенные структуры.
func exactFields(value any, typ reflect.Type) error {
	if value == nil {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
			return nil
		default:
			return fmt.Errorf("null недопустим для обязательного скалярного поля")
		}
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if field.PkgPath != "" {
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			fields[name] = field.Type
		}
		for key, child := range object {
			field, ok := fields[key]
			if !ok {
				return fmt.Errorf("обнаружено неизвестное поле закрытой схемы")
			}
			if err := exactFields(child, field); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if values, ok := value.([]any); ok {
			for _, child := range values {
				if err := exactFields(child, typ.Elem()); err != nil {
					return err
				}
			}
		}
	case reflect.Map:
		if values, ok := value.(map[string]any); ok {
			for _, child := range values {
				if err := exactFields(child, typ.Elem()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func safeTypeError(err error) string {
	if e, ok := err.(*json.UnmarshalTypeError); ok {
		return "неверный тип поля " + e.Field
	}
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return "обнаружено неизвестное поле"
	}
	return "ошибка декодирования"
}

func jsonValue(node *yaml.Node, depth int, count *int) (any, error) {
	*count++
	if depth > maxDepth || *count > maxNodes {
		return nil, fmt.Errorf("превышена допустимая сложность конфигурации")
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("YAML-якоря и ссылки запрещены")
	}
	switch node.Kind {
	case yaml.MappingNode:
		if node.Tag != "!!map" {
			return nil, fmt.Errorf("пользовательские теги запрещены")
		}
		result := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Anchor != "" || key.Value == "<<" {
				return nil, fmt.Errorf("ключ должен быть строкой, merge запрещён")
			}
			if _, ok := result[key.Value]; ok {
				return nil, fmt.Errorf("повторный ключ запрещён")
			}
			value, err := jsonValue(node.Content[i+1], depth+1, count)
			if err != nil {
				return nil, err
			}
			result[key.Value] = value
		}
		return result, nil
	case yaml.SequenceNode:
		if node.Tag != "!!seq" {
			return nil, fmt.Errorf("пользовательские теги запрещены")
		}
		result := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := jsonValue(child, depth+1, count)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!str":
			return node.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool":
			if node.Value == "true" {
				return true, nil
			}
			if node.Value == "false" {
				return false, nil
			}
			return nil, fmt.Errorf("булевы значения записываются true/false")
		case "!!int", "!!float":
			if !jsonNumber.MatchString(node.Value) {
				return nil, fmt.Errorf("требуется конечное десятичное число в синтаксисе JSON")
			}
			return json.Number(node.Value), nil
		default:
			return nil, fmt.Errorf("тег или тип YAML не входит в JSON-совместимую схему")
		}
	default:
		return nil, fmt.Errorf("неподдерживаемый узел YAML")
	}
}
