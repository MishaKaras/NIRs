package storage_test

import (
	"bytes"
	"encoding/json"
	"nir.local/forensics/internal/cli"
	"nir.local/forensics/internal/integrity"
	"os"
	"path/filepath"
	"testing"
)

func TestDiagnosisWithoutRootNeverClaimsVerification(t *testing.T) {
	for _, kind := range []string{"intact", "pending", "torn", "orphan-raw", "missing-raw", "custody-gap"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, "host.proc")
			if kind != "pending" && kind != "torn" {
				a, err := f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
				check(t, err)
				f.artifacts = append(f.artifacts, a)
			}
			check(t, f.session.Close())
			switch kind {
			case "orphan-raw":
				write(t, filepath.Join(f.path, "artifacts", "host", "orphan.raw"), source)
			case "missing-raw":
				check(t, os.Remove(filepath.Join(f.path, f.artifacts[0].RawRef)))
			case "custody-gap":
				write(t, filepath.Join(f.path, "custody.jsonl"), nil)
			}
			if kind == "torn" {
				file, err := os.OpenFile(filepath.Join(f.path, "manifest.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
				check(t, err)
				_, err = file.WriteString(`{"torn":`)
				check(t, err)
				check(t, file.Close())
				write(t, filepath.Join(f.path, "artifacts", "host", "orphan.partial"), source)
			}
			result, err := integrity.Diagnose(ctx, f.path)
			check(t, err)
			if result.Trusted || len(result.Limitations) == 0 || kind != "intact" && len(result.Issues) == 0 {
				t.Fatalf("неверная диагностика: %+v", result)
			}
			var out, diagnostics bytes.Buffer
			code := cli.Run([]string{"diagnose", "--session", f.path}, &out, &diagnostics)
			if kind == "intact" && code != 0 || kind != "intact" && code != 1 {
				t.Fatalf("код диагностики %d", code)
			}
			var decoded integrity.Diagnosis
			check(t, json.Unmarshal(out.Bytes(), &decoded))
			if decoded.Trusted {
				t.Fatal("CLI выдал недоверенную диагностику за проверку")
			}
		})
	}
}
