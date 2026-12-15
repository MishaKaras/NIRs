package config

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"nir.local/forensics/internal/model"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_.-]*$`)
var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var podName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
var requiredRanks = map[string]int{"host.proc": 1, "ctr.net": 1, "ctr.upper": 3, "ctr.inspect": 5, "pod.spec": 5, "ctr.logs": 6, "k8s.events": 7, "host.audit": 9, "k8s.audit": 10, "net.dns": 11, "img.meta": 13, "img.registry": 13, "k8s.objects": 14}
var requiredTopology = map[string]struct {
	level       model.Level
	granularity model.Granularity
}{
	"host.proc": {model.HostLevel, model.NodeObject}, "host.audit": {model.HostLevel, model.NodeObject},
	"ctr.net": {model.ContainerLevel, model.ContainerObject}, "ctr.upper": {model.ContainerLevel, model.ContainerObject}, "ctr.inspect": {model.ContainerLevel, model.ContainerObject}, "ctr.logs": {model.ContainerLevel, model.ContainerObject},
	"pod.spec": {model.OrchestratorLevel, model.PodObject}, "k8s.events": {model.OrchestratorLevel, model.ClusterObject}, "k8s.audit": {model.OrchestratorLevel, model.NodeObject}, "k8s.objects": {model.OrchestratorLevel, model.ClusterObject},
	"net.dns": {model.NetworkLevel, model.ClusterObject}, "img.meta": {model.ImageLevel, model.ImageObject}, "img.registry": {model.ImageLevel, model.ImageObject},
}

func version(v string) error {
	if v != model.FormatVersion {
		return fmt.Errorf("неподдерживаемая format_version; требуется %q", model.FormatVersion)
	}
	return nil
}
func text(s string) bool {
	return s != "" && utf8.ValidString(s) && len(s) <= 4096 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func absolute(s string) bool { return text(s) && path.IsAbs(s) && path.Clean(s) == s }
func unique[T comparable](values []T) bool {
	seen := map[T]bool{}
	for _, v := range values {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
func classes(values []model.IncidentClass, allowEmpty bool) error {
	if (!allowEmpty && len(values) == 0) || !unique(values) {
		return fmt.Errorf("классы инцидентов должны быть неповторяющимся множеством")
	}
	for _, v := range values {
		if !slices.Contains(model.IncidentClasses, v) {
			return fmt.Errorf("неизвестный класс инцидента")
		}
	}
	return nil
}
func ValidateDescriptor(d model.CollectionDescriptor) error {
	if err := ValidatePublicDescriptor(d.Public()); err != nil {
		return err
	}
	for _, s := range []string{d.Access.DockerSocket, d.Access.ContainerdSocket, d.Access.Kubeconfig, d.Access.RegistryCredentialsFile} {
		if s != "" && !absolute(s) {
			return fmt.Errorf("параметры access должны быть абсолютными Linux-путями, секреты передаются отдельными файлами")
		}
	}
	if d.Access.DockerSocket != "" && (d.Access.ContainerdSocket != "" || d.Access.Kubeconfig != "") {
		return fmt.Errorf("укажите доступ к одной платформе")
	}
	if d.Access.DockerSocket == "" && d.Access.ContainerdSocket == "" && d.Access.Kubeconfig == "" {
		return fmt.Errorf("не указан ни один интерфейс доступа")
	}
	if (d.Scope.Namespace != nil || d.Scope.Pod != nil || d.Scope.Cluster != nil) && d.Access.Kubeconfig == "" {
		return fmt.Errorf("область Kubernetes требует access.kubeconfig")
	}
	return nil
}

func ValidatePublicDescriptor(d model.PublicDescriptor) error {
	if err := version(d.FormatVersion); err != nil {
		return err
	}
	if err := classes(d.IncidentTypes, true); err != nil {
		return err
	}
	if !absolute(d.Storage) {
		return fmt.Errorf("storage должен быть абсолютным нормализованным Linux-путём")
	}
	count := 0
	for _, selector := range []*string{d.Scope.Cluster, d.Scope.Node, d.Scope.Namespace, d.Scope.Container} {
		if selector != nil {
			count++
			if !text(*selector) {
				return fmt.Errorf("пустой или некорректный селектор scope")
			}
		}
	}
	if d.Scope.Namespace != nil && (len(*d.Scope.Namespace) > 63 || !namespaceName.MatchString(*d.Scope.Namespace)) {
		return fmt.Errorf("некорректное имя пространства имён")
	}
	if d.Scope.Pod != nil {
		count++
		if len(d.Scope.Pod.Name) > 253 || !podName.MatchString(d.Scope.Pod.Name) || len(d.Scope.Pod.Namespace) > 63 || !namespaceName.MatchString(d.Scope.Pod.Namespace) {
			return fmt.Errorf("pod требует корректные name и namespace")
		}
	}
	if count != 1 {
		return fmt.Errorf("scope должен содержать ровно один селектор: cluster/node/namespace/pod/container")
	}
	if p := d.Scope.Primary; p != nil {
		n := 0
		for _, s := range []*string{p.Container, p.Pod} {
			if s != nil {
				n++
				if !text(*s) {
					return fmt.Errorf("primary содержит пустой селектор")
				}
			}
		}
		if n != 1 {
			return fmt.Errorf("primary требует ровно один container или pod")
		}
		if p.Pod != nil && (len(*p.Pod) > 253 || !podName.MatchString(*p.Pod)) {
			return fmt.Errorf("некорректное имя primary.pod")
		}
		if p.Namespace != nil && (p.Pod == nil || len(*p.Namespace) > 63 || !namespaceName.MatchString(*p.Namespace)) {
			return fmt.Errorf("primary.namespace применим только к pod и должен быть корректным")
		}
		if p.Pod != nil && p.Namespace == nil && d.Scope.Namespace == nil && d.Scope.Pod == nil {
			return fmt.Errorf("для primary.pod необходимо пространство имён")
		}
		if p.Namespace != nil && d.Scope.Namespace != nil && *p.Namespace != *d.Scope.Namespace {
			return fmt.Errorf("primary находится вне выбранного пространства имён")
		}
		if d.Scope.Pod != nil && p.Pod != nil && (*p.Pod != d.Scope.Pod.Name || (p.Namespace != nil && *p.Namespace != d.Scope.Pod.Namespace)) {
			return fmt.Errorf("primary.pod находится вне выбранного пода")
		}
		if d.Scope.Container != nil && (p.Container == nil || *p.Container != *d.Scope.Container) {
			return fmt.Errorf("primary находится вне выбранного контейнера")
		}
	}
	if d.KubeAuditLevel != "" && d.KubeAuditLevel != "None" && d.KubeAuditLevel != "Metadata" && d.KubeAuditLevel != "Request" && d.KubeAuditLevel != "RequestResponse" {
		return fmt.Errorf("неизвестный уровень аудита Kubernetes")
	}
	return nil
}

func ValidateCatalog(c model.Catalog) error {
	if err := version(c.FormatVersion); err != nil {
		return err
	}
	if len(c.ArtifactTypes) == 0 {
		return fmt.Errorf("каталог пуст")
	}
	seen := map[string]bool{}
	validCaps := []model.Capability{model.DockerAPI, model.CRI, model.KubernetesAPI, model.KubernetesAudit, model.Auditd, model.DNSLog, model.Registry}
	validPrivileges := []model.Privilege{model.Root, model.RuntimeSocket, model.KubernetesGet, model.KubernetesList}
	checkPrivileges := func(p []model.Privilege) bool {
		if !unique(p) {
			return false
		}
		for _, v := range p {
			if !slices.Contains(validPrivileges, v) {
				return false
			}
		}
		return true
	}
	for _, a := range c.ArtifactTypes {
		if expected, ok := requiredTopology[a.ID]; ok && (a.Level != expected.level || a.Granularity != expected.granularity) {
			return fmt.Errorf("тип %s: изменены согласованные уровень или гранулярность", a.ID)
		}
		if !identifier.MatchString(a.ID) || seen[a.ID] {
			return fmt.Errorf("идентификаторы типов должны быть корректными и уникальными")
		}
		seen[a.ID] = true
		if !slices.Contains([]model.Level{model.HostLevel, model.ContainerLevel, model.OrchestratorLevel, model.ImageLevel, model.NetworkLevel}, a.Level) {
			return fmt.Errorf("тип %s: неизвестный уровень", a.ID)
		}
		if !slices.Contains([]model.Granularity{model.NodeObject, model.ContainerObject, model.PodObject, model.ClusterObject, model.ImageObject}, a.Granularity) {
			return fmt.Errorf("тип %s: неизвестная гранулярность", a.ID)
		}
		if a.VolatilityRank < 1 || a.VolatilityRank > 15 || (requiredRanks[a.ID] != 0 && requiredRanks[a.ID] != a.VolatilityRank) {
			return fmt.Errorf("тип %s: недопустимый ранг или изменение согласованного ранга", a.ID)
		}
		if !text(a.Source) || !identifier.MatchString(a.Collector) || (a.Normalizer != "" && !identifier.MatchString(a.Normalizer)) || a.TimeoutSeconds <= 0 || a.TimeoutSeconds > 86400 {
			return fmt.Errorf("тип %s: неверный источник, исполнитель или таймаут", a.ID)
		}
		sourceURL, err := url.Parse(a.Source)
		if err != nil || sourceURL.User != nil || sourceURL.RawQuery != "" || sourceURL.Fragment != "" {
			return fmt.Errorf("тип %s: источник не допускает учётные данные и параметры URL", a.ID)
		}
		if len(a.Platforms) == 0 || !unique(a.Platforms) {
			return fmt.Errorf("тип %s: необходимо непустое множество платформ", a.ID)
		}
		for _, p := range a.Platforms {
			if p != model.Docker && p != model.K3s {
				return fmt.Errorf("тип %s: неизвестная платформа", a.ID)
			}
		}
		if !checkPrivileges(a.Privileges) || len(a.Alternatives) == 0 {
			return fmt.Errorf("тип %s: неверные привилегии или отсутствуют альтернативы", a.ID)
		}
		for _, alt := range a.Alternatives {
			if !unique(alt.Capabilities) || !checkPrivileges(alt.Privileges) {
				return fmt.Errorf("тип %s: неверное предусловие", a.ID)
			}
			for _, cap := range alt.Capabilities {
				if !slices.Contains(validCaps, cap) {
					return fmt.Errorf("тип %s: неизвестная возможность", a.ID)
				}
			}
		}
	}
	for id := range requiredRanks {
		if !seen[id] {
			return fmt.Errorf("каталог не содержит обязательный тип %s", id)
		}
	}
	return nil
}

func ValidateProfiles(p model.Profiles, c model.Catalog) error {
	if err := version(p.FormatVersion); err != nil {
		return err
	}
	types := map[string]bool{}
	for _, a := range c.ArtifactTypes {
		types[a.ID] = true
	}
	references := func(ids []string) error {
		if !unique(ids) {
			return fmt.Errorf("повторный тип в профиле")
		}
		for _, id := range ids {
			if !types[id] {
				return fmt.Errorf("профиль ссылается на отсутствующий тип")
			}
		}
		return nil
	}
	if err := references(p.Base); err != nil {
		return err
	}
	for _, id := range []string{"host.proc", "ctr.inspect", "pod.spec", "k8s.events"} {
		if !slices.Contains(p.Base, id) {
			return fmt.Errorf("базовый набор не содержит %s", id)
		}
	}
	seen := map[model.IncidentClass]bool{}
	for _, profile := range p.Profiles {
		if err := classes([]model.IncidentClass{profile.IncidentType}, false); err != nil {
			return err
		}
		if seen[profile.IncidentType] || len(profile.ArtifactTypes) == 0 {
			return fmt.Errorf("повторный или пустой профиль")
		}
		seen[profile.IncidentType] = true
		if err := references(profile.ArtifactTypes); err != nil {
			return err
		}
	}
	if len(seen) != len(model.IncidentClasses) {
		return fmt.Errorf("требуются профили всех пяти классов")
	}
	return nil
}
