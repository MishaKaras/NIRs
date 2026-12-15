// Package cli предоставляет командный интерфейс; сбор Docker и проверку целостности.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/coordinator"
	"nir.local/forensics/internal/dockercollect"
	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
)

const Version = "0.6.2-p10"
const help = `nirctl: сбор, проверка и анализ контейнерных артефактов

Команды:
  analyze --session PATH --root-file FILE --new-root FILE [--rules FILE]   анализ и правила
  report  --session PATH --root-file FILE --new-root FILE [--rules FILE]   анализ и отчёты JSON и HTML
  validate   проверить дескриптор, каталог, профили и правила
  plan       вывести выбранные типы; область и источники ещё не исследуются
  collect --validate-only   проверить конфигурацию без запуска сбора
  verify --session PATH --root-file FILE [--prefix]   проверить сессию
  diagnose --session PATH   найти признаки сбоя без подтверждения целостности
  version    вывести версию

  collect [--workers 1..4]   собрать источники Docker или k3s и вывести путь к внешнему корню
Выполнять из каталога code/. Для справки команды: --help.
`

type Bundle struct {
	Descriptor model.CollectionDescriptor
	Catalog    model.Catalog
	Profiles   model.Profiles
	Rules      model.RuleSet
}

func loadBundle(descriptor, catalog, profiles, rules string) (Bundle, error) {
	var b Bundle
	var err error
	if b.Descriptor, err = config.Load[model.CollectionDescriptor](descriptor); err != nil {
		return b, err
	}
	if err = config.ValidateDescriptor(b.Descriptor); err != nil {
		return b, err
	}
	if b.Catalog, err = config.Load[model.Catalog](catalog); err != nil {
		return b, err
	}
	if err = config.ValidateCatalog(b.Catalog); err != nil {
		return b, err
	}
	if b.Profiles, err = config.Load[model.Profiles](profiles); err != nil {
		return b, err
	}
	if err = config.ValidateProfiles(b.Profiles, b.Catalog); err != nil {
		return b, err
	}
	if b.Rules, err = config.Load[model.RuleSet](rules); err != nil {
		return b, err
	}
	if err = config.ValidateRules(b.Rules); err != nil {
		return b, err
	}
	return b, nil
}

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stdout, help)
		return 0
	}
	command := args[0]
	if command == "version" {
		if len(args) != 1 {
			fmt.Fprintln(stderr, "version не принимает аргументы")
			return 2
		}
		fmt.Fprintln(stdout, Version)
		return 0
	}
	switch command {
	case "diagnose":
		return diagnose(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "analyze", "report":
		return analyze(command, args[1:], stdout, stderr)
	case "validate", "plan", "collect":
	default:
		fmt.Fprintln(stderr, "Неизвестная команда. Используйте nirctl --help.")
		return 2
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	descriptor := flags.String("descriptor", "configs/descriptor.docker.yaml", "дескриптор YAML/JSON")
	catalog := flags.String("catalog", "configs/catalog.yaml", "каталог типов")
	profiles := flags.String("profiles", "configs/profiles.yaml", "профили инцидентов")
	rules := flags.String("rules", "configs/rules.yaml", "два поддерживаемых вида правил")
	var validateOnly bool
	workers := dockercollect.DefaultWorkers
	if command == "collect" {
		flags.IntVar(&workers, "workers", workers, "число исполнителей в одном ранге (1–4)")
		flags.BoolVar(&validateOnly, "validate-only", false, "проверить без сбора")
	}
	flags.Usage = func() { fmt.Fprintf(stderr, "nirctl %s [параметры]\n", command); flags.PrintDefaults() }
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Позиционные аргументы после параметров не допускаются")
		return 2
	}
	if workers < 1 || workers > 4 {
		fmt.Fprintln(stderr, "Число исполнителей должно быть от 1 до 4")
		return 2
	}
	bundle, err := loadBundle(*descriptor, *catalog, *profiles, *rules)
	if err != nil {
		fmt.Fprintf(stderr, "Конфигурация отклонена: %v\n", err)
		return 2
	}
	if command == "collect" && !validateOnly {
		result, err := dockercollect.CollectWithWorkers(context.Background(), bundle.Descriptor, bundle.Catalog, bundle.Profiles, Version, workers)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 3
		}
		if err = json.NewEncoder(stdout).Encode(result); err != nil {
			return 1
		}
		if result.Failed > 0 {
			return 1
		}
		return 0
	}
	selected := coordinator.SelectTypes(bundle.Descriptor, bundle.Catalog, bundle.Profiles)
	type item struct {
		ID   string `json:"id"`
		Rank int    `json:"rank"`
	}
	items := make([]item, 0, len(selected))
	for _, a := range selected {
		items = append(items, item{a.ID, a.VolatilityRank})
	}
	result := struct {
		FormatVersion       string                 `json:"format_version"`
		Phase               string                 `json:"phase"`
		Validated           bool                   `json:"validated"`
		CollectionStarted   bool                   `json:"collection_started"`
		ScopeResolved       bool                   `json:"scope_resolved"`
		CapabilitiesChecked bool                   `json:"capabilities_checked"`
		Descriptor          model.PublicDescriptor `json:"descriptor"`
		Selected            []item                 `json:"selected_types"`
		Rules               int                    `json:"rules"`
	}{FormatVersion: model.FormatVersion, Phase: "P3", Validated: true, Descriptor: bundle.Descriptor.Public(), Selected: items, Rules: len(bundle.Rules.Rules)}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintln(stderr, "Не удалось вывести результат проверки")
		return 2
	}
	return 0
}

func diagnose(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	flags.SetOutput(stderr)
	session := flags.String("session", "", "каталог незавершённой сессии")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *session == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Нужен --session; позиционные аргументы запрещены")
		return 2
	}
	result, err := integrity.Diagnose(context.Background(), *session)
	if err != nil {
		fmt.Fprintf(stderr, "Диагностика не завершена: %v\n", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(result); err != nil {
		return 1
	}
	if len(result.Issues) > 0 {
		return 1
	}
	return 0
}

func verify(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	session := flags.String("session", "", "каталог сессии")
	rootFile := flags.String("root-file", "", "доверенная контрольная точка вне сессии")
	prefix := flags.Bool("prefix", false, "проверить только закреплённый префикс; хвост не проверяется")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *session == "" || *rootFile == "" {
		fmt.Fprintln(stderr, "Нужны --session и --root-file; позиционные аргументы запрещены")
		return 2
	}
	trusted, err := integrity.LoadTrustedRoot(*session, *rootFile)
	if err != nil {
		fmt.Fprintf(stderr, "Внешний корень отклонён: %v\n", err)
		return 2
	}
	result, verifyErr := integrity.Verify(context.Background(), *session, trusted, *prefix)
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(result); err != nil {
		fmt.Fprintln(stderr, "Не удалось вывести результат проверки")
		return 2
	}
	if verifyErr != nil {
		fmt.Fprintf(stderr, "Проверка не пройдена: %v\n", verifyErr)
		return 1
	}
	return 0
}
