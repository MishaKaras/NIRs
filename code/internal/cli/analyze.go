package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"nir.local/forensics/internal/analysis"
	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/report"
	"nir.local/forensics/internal/storage"
)

func analyze(command string, args []string, out, diag io.Writer) int {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	ruleFile := f.String("rules", "configs/rules.yaml", "набор статических и событийных правил")
	f.SetOutput(diag)
	path := f.String("session", "", "каталог сессии")
	root := f.String("root-file", "", "доверенный внешний корень")
	next := f.String("new-root", "", "новый файл внешнего корня")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 || *path == "" || *root == "" || *next == "" {
		fmt.Fprintln(diag, "Нужны --session, --root-file и --new-root")
		return 2
	}
	rules, err := config.Load[model.RuleSet](*ruleFile)
	if err == nil {
		err = config.ValidateRules(rules)
	}
	if err != nil {
		fmt.Fprintln(diag, err)
		return 2
	}
	target, err := integrity.ExternalPath(*path, *next)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 2
	}
	if _, err = os.Lstat(target); !os.IsNotExist(err) {
		fmt.Fprintln(diag, "нужен новый файл корня")
		return 2
	}
	trusted, err := integrity.LoadTrustedRoot(*path, *root)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 2
	}
	ctx := context.Background()
	s, err := storage.OpenAnalysis(ctx, *path, trusted, "nirctl "+command+" "+Version)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	defer s.Close()
	result, err := analysis.Run(ctx, s, rules)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	raw, err := json.Marshal(result)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	ref, err := s.SaveDerived(ctx, "analysis", "json", bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	receipt := map[string]any{"analysis": ref, "root_file": target}
	if command == "report" {
		j, h, err := report.Save(ctx, s, result, ref)
		if err != nil {
			fmt.Fprintln(diag, err)
			return 1
		}
		receipt["json"] = j
		receipt["html"] = h
	}
	if _, err = s.Finish(ctx, target); err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		return 1
	}
	return 0
}
