package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nir.local/forensics/internal/model"
)

func configArgs(command, descriptor string) []string {
	base := filepath.Join("..", "..", "configs")
	return []string{command, "--descriptor", descriptor, "--catalog", filepath.Join(base, "catalog.yaml"), "--profiles", filepath.Join(base, "profiles.yaml"), "--rules", filepath.Join(base, "rules.yaml")}
}
func TestValidationDoesNotAccessRuntimeOrCreateStorage(t *testing.T) {
	dir := t.TempDir()
	storage := filepath.Join(dir, "not-created")
	d := model.CollectionDescriptor{FormatVersion: "1", Scope: model.ScopeExpr{Node: func() *string { s := "node"; return &s }()}, Storage: storage, Access: model.Access{DockerSocket: "/does-not-exist/SECRET_SENTINEL.sock"}}
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "descriptor.json")
	if err = os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"validate", "plan", "collect"} {
		t.Run(command, func(t *testing.T) {
			args := configArgs(command, filename)
			if command == "collect" {
				args = append(args, "--validate-only")
			}
			var out, diagnostics bytes.Buffer
			if code := Run(args, &out, &diagnostics); code != 0 {
				t.Fatalf("код %d: %s", code, diagnostics.String())
			}
			if strings.Contains(out.String(), "SECRET_SENTINEL") || strings.Contains(out.String(), `"access"`) {
				t.Fatal("access выведен в результат")
			}
			var result struct {
				Validated, CollectionStarted, ScopeResolved, CapabilitiesChecked bool
				Selected                                                         []any `json:"selected_types"`
			}
			// Поля с подчёркиваниями проверяются отдельно через карту.
			var raw map[string]any
			if err = json.Unmarshal(out.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if raw["validated"] != true || raw["collection_started"] != false || raw["scope_resolved"] != false || raw["capabilities_checked"] != false {
				t.Fatal("проверка конфигурации выдаётся за работу с живой средой")
			}
			if err = json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Selected) != 13 {
				t.Fatal("сокращён полный каталог")
			}
			if _, err = os.Stat(storage); !os.IsNotExist(err) {
				t.Fatal("валидация создала хранилище")
			}
		})
	}
	var out, diagnostics bytes.Buffer
	if code := Run(configArgs("collect", filename), &out, &diagnostics); code != 3 || out.Len() != 0 {
		t.Fatal("несуществующий сбор выдан за успех")
	}
	if code := Run([]string{"analyze"}, &out, &diagnostics); code != 2 {
		t.Fatal("анализ без параметров должен быть отклонён")
	}
	if code := Run([]string{"report"}, &out, &diagnostics); code != 2 {
		t.Fatal("отчёт без параметров должен быть отклонён")
	}
}
func TestBadConfigurationRejectedBeforeCollection(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(filename, []byte("format_version: '1'\npassword: SECRET_SENTINEL\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	if code := Run(configArgs("collect", filename), &out, &diagnostics); code != 2 {
		t.Fatalf("неверный код: %d", code)
	}
	if out.Len() != 0 || strings.Contains(diagnostics.String(), "SECRET_SENTINEL") {
		t.Fatal("неверная конфигурация раскрыта или принята")
	}
}
