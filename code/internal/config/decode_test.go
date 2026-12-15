package config

import (
	"strings"
	"testing"
)

type sample struct {
	N       int  `json:"n"`
	Enabled bool `json:"enabled"`
	Access  struct {
		Path string `json:"path"`
	} `json:"access"`
}

func TestClosedDecoding(t *testing.T) {
	cases := []struct{ name, format, data string }{
		{"unknown", ".yaml", "n: 1\npassword: SECRET_SENTINEL"},
		{"case alias", ".json", `{"N":1}`},
		{"case duplicate", ".json", `{"n":1,"N":2}`},
		{"nested case alias", ".json", `{"access":{"PATH":"SECRET_SENTINEL"}}`},
		{"null integer", ".json", `{"n":null}`},
		{"null bool", ".json", `{"enabled":null}`},
		{"nested unknown", ".json", `{"access":{"path":"/x","token":"SECRET_SENTINEL"}}`},
		{"duplicate YAML", ".yaml", "n: 1\nn: 2"},
		{"duplicate JSON escaped", ".json", `{"n":1,"\u006e":2}`},
		{"alias", ".yaml", "n: &value 1\nenabled: *value"},
		{"unused anchor", ".yaml", "n: &value 1"},
		{"merge", ".yaml", "<<: {n: 1}"},
		{"custom tag", ".yaml", "n: !my-number 1"},
		{"timestamp", ".yaml", "n: 2026-12-10"},
		{"non-string key", ".yaml", "1: value"},
		{"multiple", ".yaml", "n: 1\n---\nn: 2"},
		{"trailing JSON", ".json", `{"n":1} {"n":2}`},
		{"JSON comment", ".json", "{\"n\":1 /* SECRET_SENTINEL */}"},
		{"JSON flow YAML", ".json", "{n: 1}"},
		{"string integer", ".yaml", "n: '1'"},
		{"boolean yes", ".yaml", "enabled: yes"},
		{"hex", ".yaml", "n: 0xff"},
		{"octal", ".yaml", "n: 012"},
		{"NaN", ".yaml", "n: .nan"},
		{"empty", ".yaml", ""},
		{"non-object", ".json", `[1,2]`},
		{"unpaired surrogate", ".json", `{"access":{"path":"\ud800"}}`},
		{"UTF8", ".yaml", string([]byte{0xff})},
		{"size", ".yaml", strings.Repeat(" ", MaxConfigBytes+1)},
		{"depth", ".yaml", "n: " + strings.Repeat("[", maxDepth+2) + "1" + strings.Repeat("]", maxDepth+2)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode[sample]([]byte(tc.data), tc.format)
			if err == nil {
				t.Fatal("неверная конфигурация принята")
			}
			if strings.Contains(err.Error(), "SECRET_SENTINEL") {
				t.Fatal("значение секрета попало в диагностику")
			}
		})
	}
	for _, tc := range []struct{ format, data string }{{".yaml", "n: 1\nenabled: true\naccess: {path: '/not-read'}"}, {".json", `{"n":1,"enabled":true,"access":{"path":"/not-read"}}`}} {
		got, err := Decode[sample]([]byte(tc.data), tc.format)
		if err != nil {
			t.Fatal(err)
		}
		if got.N != 1 || !got.Enabled || got.Access.Path != "/not-read" {
			t.Fatal("значения изменились при разборе")
		}
	}
}
