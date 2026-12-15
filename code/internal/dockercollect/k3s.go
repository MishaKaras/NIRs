package dockercollect

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type podIdentity struct{ UID, Name, Namespace string }

// Пустая остановленная песочница может пережить удаление пода и повторное
// создание одноимённого. Контейнеры любых состояний связываются отдельно по UID.
func readyPods(sandboxes []*cri.PodSandbox, valid map[string]podIdentity) []podIdentity {
	var pods []podIdentity
	for _, sandbox := range sandboxes {
		if p, ok := valid[sandbox.GetId()]; ok && sandbox.GetState() == cri.PodSandboxState_SANDBOX_READY {
			pods = append(pods, p)
		}
	}
	return pods
}

type k3sSources struct {
	conn       *grpc.ClientConn
	cri        cri.RuntimeServiceClient
	kube       *kubeAPI
	pods       map[string]podIdentity
	containers map[string]*cri.Container
	images     map[string]string // digest цели containerd или ссылка, если digest недоступен
	upstream   map[string]string
	dns        []*cri.Container
	namespace  string
}

func containerdContext(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "containerd-namespace", "k8s.io")
}

func collectK3s(ctx context.Context, d model.CollectionDescriptor, c model.Catalog, p model.Profiles, version string, workers int) (Receipt, error) {
	sources := k3sSources{pods: map[string]podIdentity{}, containers: map[string]*cri.Container{}, images: map[string]string{}, upstream: map[string]string{}}
	if d.Access.ContainerdSocket != "" {
		conn, err := grpc.NewClient("unix://"+d.Access.ContainerdSocket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return Receipt{}, fmt.Errorf("не удалось создать клиент локального сокета k3s")
		}
		defer conn.Close()
		sources.conn = conn
		sources.cri = cri.NewRuntimeServiceClient(conn)
	}
	sources.kube = openKube(d.Access.Kubeconfig)
	if sources.kube != nil {
		defer sources.kube.client.CloseIdleConnections()
	}
	env, primary, err := sources.discover(ctx, d)
	if err != nil {
		return Receipt{}, err
	}
	priv := map[model.Privilege]bool{}
	for _, capability := range env.Capabilities {
		switch capability.Capability {
		case model.CRI:
			priv[model.RuntimeSocket] = capability.Available
		case model.KubernetesAPI:
			priv[model.KubernetesGet] = capability.Available
			priv[model.KubernetesList] = capability.Available
		}
	}
	return collectPlan(ctx, d, c, p, env, primary, workers, priv, sources.preflight, func(ctx context.Context, s *storage.Session, t model.CollectionTask, env model.Environment, a model.ArtifactType) (bool, error) {
		return sources.execute(ctx, s, t, env, a, version)
	})
}

func (k *k3sSources) discover(ctx context.Context, d model.CollectionDescriptor) (model.Environment, *model.ObjectRef, error) {
	var env model.Environment
	node, err := os.Hostname()
	if err != nil {
		return env, nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return env, nil, err
	}
	env = model.Environment{Platform: model.K3s, NodeID: node, BootID: strings.TrimSpace(string(boot)), TimeReference: model.TimeReference{Reference: "UTC исследуемого узла", Method: "смещение и погрешность не измерялись"}}
	scope := d.Scope
	cluster := "k3s"
	if k.kube != nil {
		cluster = k.kube.cluster
	}
	if scope.Node != nil && *scope.Node != node || scope.Cluster != nil && *scope.Cluster != cluster {
		return env, nil, fmt.Errorf("селектор не соответствует локальному узлу или кластеру kubeconfig")
	}
	env.Objects = []model.ObjectRef{{Kind: model.NodeObject, ID: node, NodeID: node}, {Kind: model.ClusterObject, ID: cluster, NodeID: node}}
	apiOK := k.kube != nil && k.kube.available(ctx)
	api := model.CapabilityObservation{Capability: model.KubernetesAPI, Available: apiOK, Reason: "API Kubernetes недоступен"}
	if apiOK {
		api.Reason = "API Kubernetes отвечает; права проверяются при запросе ресурса"
	}
	env.Capabilities = append(env.Capabilities, api)
	discovery, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	var sandboxList []*cri.PodSandbox
	var containerList []*cri.Container
	criOK := false
	if k.cri != nil {
		pods, podErr := k.cri.ListPodSandbox(discovery, &cri.ListPodSandboxRequest{})
		list, listErr := k.cri.ListContainers(discovery, &cri.ListContainersRequest{})
		if podErr == nil && listErr == nil {
			criOK = true
			sandboxList = pods.Items
			containerList = list.Containers
		}
	}
	capability := model.CapabilityObservation{Capability: model.CRI, Available: criOK, Reason: "CRI v1 недоступен"}
	if criOK {
		capability.Reason = "получены списки CRI v1"
	}
	env.Capabilities = append(env.Capabilities, capability)
	if !apiOK && !criOK {
		return env, nil, fmt.Errorf("область не разрешена: недоступны CRI и Kubernetes API")
	}
	validPods := map[string]podIdentity{}
	for _, sandbox := range sandboxList {
		m := sandbox.GetMetadata()
		if m.GetUid() != "" && m.GetNamespace() != "" && m.GetName() != "" {
			validPods[sandbox.Id] = podIdentity{m.Uid, m.Name, m.Namespace}
		}
	}
	selected := map[string]podIdentity{}
	matchPod := func(p podIdentity) bool {
		return (scope.Namespace == nil || *scope.Namespace == p.Namespace) && (scope.Pod == nil || (scope.Pod.Namespace == p.Namespace && scope.Pod.Name == p.Name))
	}
	for _, c := range containerList {
		p, ok := validPods[c.PodSandboxId]
		if !ok || !containerMatchesPod(c.Labels, p) || !fullID.MatchString(c.Id) {
			continue
		}
		if p.Namespace == "kube-system" && strings.HasPrefix(p.Name, "coredns-") && c.GetMetadata().GetName() == "coredns" && c.State == cri.ContainerState_CONTAINER_RUNNING {
			k.dns = append(k.dns, c)
		}
		if !matchPod(p) || scope.Container != nil && *scope.Container != c.Id {
			continue
		}
		selected[p.UID] = p
		k.containers[c.Id] = c
		ns := p.Namespace
		env.Objects = append(env.Objects, model.ObjectRef{Kind: model.ContainerObject, ID: c.Id, NodeID: node, Namespace: &ns})
		if ref := c.ImageRef; ref != "" {
			key := ref
			image, err := images.NewImagesClient(k.conn).Get(containerdContext(discovery), &images.GetImageRequest{Name: ref})
			if err == nil && digestPattern.MatchString(image.GetImage().GetTarget().GetDigest()) {
				key = image.Image.Target.Digest
			}
			previous, exists := k.images[key]
			if !exists {
				env.Objects = append(env.Objects, model.ObjectRef{Kind: model.ImageObject, ID: key, NodeID: node})
			}
			if !exists || ref < previous {
				k.images[key] = ref
			}
			if upstream := c.GetImage().GetUserSpecifiedImage(); upstream != "" && (k.upstream[key] == "" || upstream < k.upstream[key]) {
				k.upstream[key] = upstream
			}
		}
	}
	if scope.Container == nil {
		for _, p := range readyPods(sandboxList, validPods) {
			if matchPod(p) {
				selected[p.UID] = p
			}
		}
		if apiOK {
			for _, p := range k.kube.scopePods(ctx, scope, node) {
				if matchPod(p) {
					selected[p.UID] = p
				}
			}
		}
	}
	for id, pod := range selected {
		k.pods[id] = pod
		ns := pod.Namespace
		env.Objects = append(env.Objects, model.ObjectRef{Kind: model.PodObject, ID: id, NodeID: node, Namespace: &ns})
	}
	k.namespace = ""
	if scope.Namespace != nil {
		k.namespace = *scope.Namespace
	}
	if scope.Pod != nil {
		k.namespace = scope.Pod.Namespace
	}
	if scope.Container != nil && len(selected) == 1 {
		for _, pod := range selected {
			k.namespace = pod.Namespace
		}
	}
	if (scope.Pod != nil || scope.Namespace != nil || scope.Container != nil) && len(selected) == 0 {
		return env, nil, fmt.Errorf("в области k3s нет подтверждённых подов или контейнеров")
	}
	var primary *model.ObjectRef
	for _, o := range env.Objects {
		if scope.Container != nil && o.Kind == model.ContainerObject && o.ID == *scope.Container || scope.Primary != nil && k.primaryMatches(scope, o) {
			if primary != nil {
				return env, nil, fmt.Errorf("первичная цель неоднозначна")
			}
			copy := o
			primary = &copy
		}
	}
	if scope.Primary != nil && primary == nil {
		return env, nil, fmt.Errorf("первичная цель отсутствует в области k3s")
	}
	audit := availableLog(model.KubernetesAudit, kubeAuditPath, kubeAuditRotation)
	if d.KubeAuditLevel == "None" {
		audit.Available = false
		audit.Reason = "в дескрипторе указан отключённый аудит"
	}
	env.Capabilities = append(env.Capabilities, audit)
	dns := model.CapabilityObservation{Capability: model.DNSLog, Reason: "не найден журнал запросов CoreDNS"}
	dnsConfigured := apiOK && k.kube.dnsLogging(ctx)
	for _, c := range k.dns {
		logProbe, cancel := context.WithTimeout(ctx, 2*time.Second)
		status, err := k.status(logProbe, c.Id)
		cancel()
		if err == nil {
			path, pathErr := criLogPath(status.Status)
			if pathErr == nil && availableLog(model.DNSLog, path, criRotation).Available && (dnsConfigured || hasDNSRecord(path)) {
				dns.Available = true
				dns.Reason = "доступен журнал CRI контейнера CoreDNS; полнота истории неизвестна"
				break
			}
		}
	}
	env.Capabilities = append(env.Capabilities, dns)
	return env, primary, nil
}

func (k *k3sSources) primaryMatches(scope model.ScopeExpr, o model.ObjectRef) bool {
	p := scope.Primary
	if p.Container != nil {
		return o.Kind == model.ContainerObject && o.ID == *p.Container
	}
	if o.Kind != model.PodObject || p.Pod == nil {
		return false
	}
	pod := k.pods[o.ID]
	ns := k.namespace
	if p.Namespace != nil {
		ns = *p.Namespace
	}
	return pod.Name == *p.Pod && pod.Namespace == ns
}

func containerMatchesPod(labels map[string]string, p podIdentity) bool {
	return labels["io.kubernetes.pod.uid"] == p.UID && labels["io.kubernetes.pod.name"] == p.Name && labels["io.kubernetes.pod.namespace"] == p.Namespace
}

func known(value string) model.OptionalID {
	if value == "" {
		return model.OptionalID{State: model.Unknown, Reason: "источник не вернул идентификатор"}
	}
	return model.OptionalID{State: model.Known, Value: &value}
}

func (k *k3sSources) execute(parent context.Context, s *storage.Session, t model.CollectionTask, env model.Environment, a model.ArtifactType, version string) (bool, error) {
	ctx, cancel := taskDeadline(parent, t)
	defer cancel()
	na := model.OptionalID{State: model.Inapplicable, Reason: "гранулярность источника"}
	cc := model.ContainerContext{NodeID: env.NodeID, BootID: env.BootID, ContainerID: na, PodUID: na, Namespace: na, ImageDigest: na}
	id := t.Object.ID
	if c := k.containers[id]; t.Object.Kind == model.ContainerObject && c != nil {
		cc.ContainerID = known(id)
		cc.PodUID = known(c.Labels["io.kubernetes.pod.uid"])
		cc.Namespace = known(c.Labels["io.kubernetes.pod.namespace"])
		key := c.ImageRef
		if _, suffix, ok := strings.Cut(key, "@"); ok {
			key = suffix
		}
		if !digestPattern.MatchString(key) {
			key = ""
		}
		cc.ImageDigest = known(key)
	}
	if t.Object.Kind == model.PodObject {
		cc.PodUID = known(id)
		cc.Namespace = known(k.pods[id].Namespace)
	}
	if t.Object.Kind == model.ImageObject {
		key := id
		if !digestPattern.MatchString(key) {
			key = ""
		}
		cc.ImageDigest = known(key)
	}
	observation := model.Consistency{Status: "no_change_detected", Changes: map[string]int{}}
	prov := model.Provenance{Source: a.Source, Collector: a.Collector, ToolVersion: version, Context: cc, TimeReference: env.TimeReference}
	var produce func(io.Writer) error
	switch t.TypeID {
	case "host.proc":
		prov.Method = "чтение /proc с проверкой идентичности"
		prov.Representation = "JSONL, исходные stat и cgroup в base64"
		prov.Limitations = []string{"живой срез узла"}
		produce = func(w io.Writer) error { return proc(ctx, "/proc", w, &observation) }
	case "host.audit", "k8s.audit":
		path, rotated := auditPath, numberedRotation
		if t.TypeID == "k8s.audit" {
			path, rotated = kubeAuditPath, kubeAuditRotation
		}
		prov.Source = path
		prov.Method = "закрепление журнала и ротаций"
		prov.Representation = "tar с исходными файлами"
		prov.Limitations = []string{"полнота исторической регистрации неизвестна"}
		produce = func(w io.Writer) error { return archiveLogSet(ctx, path, w, &observation, rotated) }
	case "ctr.inspect", "ctr.logs", "ctr.net", "ctr.upper", "net.dns":
		produce = k.runtimeCollector(ctx, t, &prov, &observation)
	case "pod.spec", "k8s.events", "k8s.objects":
		observation.Status = "not_checked"
		prov.Method = "чтение API Kubernetes через транспорт client-go"
		prov.Representation = "исходный JSON или ZIP с исходными страницами JSON и перечнем запросов"
		produce = func(w io.Writer) error { return k.kube.collect(ctx, t.TypeID, k.namespace, k.pods[id], w) }
	case "img.meta", "img.registry":
		observation.Status = "not_checked"
		prov.Method = "локальные containerd Images/Content и, для img.registry, чтение Docker Hub по digest"
		prov.Representation = "JSON, исходные документы в base64"
		prov.Limitations = []string{"платформа узла " + runtime.GOOS + "/" + runtime.GOARCH}
		produce = func(w io.Writer) error { return k.imageArtifact(ctx, t.TypeID, id, w) }
	default:
		return false, fmt.Errorf("нет коллектора k3s для %s", t.TypeID)
	}
	return saveStream(parent, ctx, cancel, s, t, prov, &observation, produce)
}

var dnsRecord = regexp.MustCompile(`(?m)^\S+ (stdout|stderr) [FP] .*"[^"\n]+ IN [^"\n]+" [A-Z]+ `)

func hasDNSRecord(path string) bool {
	names, _ := listLogNames(path, criRotation)
	for _, name := range names {
		if strings.HasSuffix(name, ".gz") {
			continue
		}
		file, err := openLog(filepath.Join(filepath.Dir(path), name))
		if err != nil {
			continue
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			continue
		}
		const maxTail = 64 << 10
		raw := make([]byte, min(info.Size(), maxTail))
		n, _ := file.ReadAt(raw, max(0, info.Size()-maxTail))
		file.Close()
		if dnsRecord.Match(raw[:n]) {
			return true
		}
	}
	return false
}

func availableLog(cap model.Capability, path string, rotated logRotation) model.CapabilityObservation {
	obs := model.CapabilityObservation{Capability: cap, Reason: "исходный журнал недоступен"}
	names, _ := listLogNames(path, rotated)
	for _, name := range names {
		if file, err := openLog(filepath.Join(filepath.Dir(path), name)); err == nil {
			file.Close()
			obs.Available = true
			obs.Reason = "доступен исходный файл журнала; полнота периода неизвестна"
			break
		}
	}
	return obs
}

func (k *k3sSources) containerInfo(ctx context.Context, id string) (*containers.Container, error) {
	result, err := containers.NewContainersClient(k.conn).Get(containerdContext(ctx), &containers.GetContainerRequest{ID: id})
	if err != nil {
		return nil, err
	}
	return result.Container, nil
}
