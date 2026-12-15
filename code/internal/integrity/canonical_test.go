package integrity

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishedJCSVectors(t *testing.T) {
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(strings.TrimSpace(string(cache)), "github.com/cyberphone/json-canonicalization@v0.0.0-20261011152517-32a48195b9b2", "testdata")
	files, err := os.ReadDir(filepath.Join(base, "input"))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		count++
		t.Run(file.Name(), func(t *testing.T) {
			input, err := os.ReadFile(filepath.Join(base, "input", file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			expected, err := os.ReadFile(filepath.Join(base, "output", file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			actual, err := Canonical(json.RawMessage(input))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, expected) {
				t.Fatal("JCS не совпал с опубликованным вектором")
			}
		})
	}
	if count != 6 {
		t.Fatalf("ожидались 6 векторов, получено %d", count)
	}
}
func TestCanonicalMetadataRejectsInvalidEncodingAndAmbiguity(t *testing.T) {
	if _, err := Canonical(map[string]string{"source": string([]byte{0xff})}); err == nil {
		t.Fatal("некорректный UTF-8 метаданных незаметно заменён")
	}
	for _, input := range []string{`{"x":1,"x":2}`, `{"x":"\ud800"}`, "{\"x\":\"\xff\"}", `{ "x": 1 }`, `{"x":1e0}`} {
		if _, err := DecodeCanonical[map[string]any]([]byte(input)); err == nil {
			t.Errorf("принята некорректная или неканоническая запись: %q", input)
		}
	}
}
func TestBoundedJSONLines(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		wantErr    bool
	}{{"valid", "{}\n", false}, {"empty", "\n", true}, {"torn", "{}", true}, {"oversize", strings.Repeat("x", MaxLineBytes+1) + "\n", true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadLine(bufio.NewReader(strings.NewReader(tc.data)))
			if (err != nil) != tc.wantErr {
				t.Fatalf("ошибка: %v", err)
			}
		})
	}
	if _, err := ReadLine(bufio.NewReader(strings.NewReader(""))); err != io.EOF {
		t.Fatal("пустой поток не EOF")
	}
}
