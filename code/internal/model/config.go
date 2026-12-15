// Package model содержит общие контракты шести компонентов.
package model

import "encoding/json"

const FormatVersion = "1"

type IncidentClass string

const (
	ImageIncident        IncidentClass = "image"
	RuntimeIncident      IncidentClass = "runtime"
	EscapeIncident       IncidentClass = "escape"
	ControlPlaneIncident IncidentClass = "control_plane"
	NetworkIncident      IncidentClass = "network"
)

var IncidentClasses = []IncidentClass{ImageIncident, RuntimeIncident, EscapeIncident, ControlPlaneIncident, NetworkIncident}

type Level string

const (
	HostLevel         Level = "host"
	ContainerLevel    Level = "container"
	OrchestratorLevel Level = "orchestrator"
	ImageLevel        Level = "image"
	NetworkLevel      Level = "network"
)

type ObjectKind string
type Granularity = ObjectKind

const (
	ContainerObject Granularity = "container"
	PodObject       Granularity = "pod"
	NodeObject      Granularity = "node"
	ClusterObject   Granularity = "cluster"
	ImageObject     Granularity = "image"
	ProcessObject   ObjectKind  = "process"
	CgroupObject    ObjectKind  = "cgroup"
	EventObject     ObjectKind  = "event"
	NamespaceObject ObjectKind  = "namespace"
)

type Platform string

const (
	Docker Platform = "docker"
	K3s    Platform = "k3s"
)

type Capability string

const (
	DockerAPI       Capability = "docker"
	CRI             Capability = "cri"
	KubernetesAPI   Capability = "k8s_api"
	KubernetesAudit Capability = "k8s_audit"
	Auditd          Capability = "auditd"
	DNSLog          Capability = "dns_log"
	Registry        Capability = "registry"
)

type Privilege string

const (
	Root           Privilege = "root"
	RuntimeSocket  Privilege = "runtime_socket"
	KubernetesGet  Privilege = "k8s_get"
	KubernetesList Privilege = "k8s_list"
)

type NamespacedName struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}
type PrimaryTarget struct {
	Container *string `json:"container,omitempty"`
	Pod       *string `json:"pod,omitempty"`
	Namespace *string `json:"namespace,omitempty"`
}
type ScopeExpr struct {
	Cluster   *string         `json:"cluster,omitempty"`
	Node      *string         `json:"node,omitempty"`
	Namespace *string         `json:"namespace,omitempty"`
	Pod       *NamespacedName `json:"pod,omitempty"`
	Container *string         `json:"container,omitempty"`
	Primary   *PrimaryTarget  `json:"primary,omitempty"`
}

// Access содержит только ссылки, никогда не содержимое credentials.
type Access struct {
	DockerSocket            string `json:"docker_socket,omitempty"`
	ContainerdSocket        string `json:"containerd_socket,omitempty"`
	Kubeconfig              string `json:"kubeconfig,omitempty"`
	RegistryCredentialsFile string `json:"registry_credentials_file,omitempty"`
}
type CollectionDescriptor struct {
	FormatVersion  string          `json:"format_version"`
	Scope          ScopeExpr       `json:"scope"`
	IncidentTypes  []IncidentClass `json:"incident_types"`
	Storage        string          `json:"storage"`
	KubeAuditLevel string          `json:"kube_audit_level,omitempty"`
	Access         Access          `json:"access"`
}

// PublicDescriptor используется в манифесте/отчёте вместо входного дескриптора.
type PublicDescriptor struct {
	FormatVersion  string          `json:"format_version"`
	Scope          ScopeExpr       `json:"scope"`
	IncidentTypes  []IncidentClass `json:"incident_types"`
	Storage        string          `json:"storage"`
	KubeAuditLevel string          `json:"kube_audit_level,omitempty"`
}

func (d CollectionDescriptor) Public() PublicDescriptor {
	scope := d.Scope
	copyString := func(p *string) *string {
		if p == nil {
			return nil
		}
		v := *p
		return &v
	}
	scope.Cluster = copyString(scope.Cluster)
	scope.Node = copyString(scope.Node)
	scope.Namespace = copyString(scope.Namespace)
	scope.Container = copyString(scope.Container)
	if scope.Pod != nil {
		v := *scope.Pod
		scope.Pod = &v
	}
	if scope.Primary != nil {
		p := *scope.Primary
		p.Container = copyString(p.Container)
		p.Pod = copyString(p.Pod)
		p.Namespace = copyString(p.Namespace)
		scope.Primary = &p
	}
	return PublicDescriptor{d.FormatVersion, scope, append([]IncidentClass{}, d.IncidentTypes...), d.Storage, d.KubeAuditLevel}
}

type Prerequisites struct {
	Capabilities []Capability `json:"capabilities"`
	Privileges   []Privilege  `json:"privileges"`
}
type ArtifactType struct {
	ID             string          `json:"id"`
	Level          Level           `json:"level"`
	Granularity    Granularity     `json:"granularity"`
	Source         string          `json:"source"`
	Collector      string          `json:"collector"`
	Normalizer     string          `json:"normalizer,omitempty"`
	VolatilityRank int             `json:"volatility_rank"`
	Platforms      []Platform      `json:"platforms"`
	Privileges     []Privilege     `json:"privileges"`
	Alternatives   []Prerequisites `json:"alternatives"`
	TimeoutSeconds int             `json:"timeout_seconds"`
}
type Catalog struct {
	FormatVersion string         `json:"format_version"`
	ArtifactTypes []ArtifactType `json:"artifact_types"`
}
type Profile struct {
	IncidentType  IncidentClass `json:"incident_type"`
	ArtifactTypes []string      `json:"artifact_types"`
}
type Profiles struct {
	FormatVersion string    `json:"format_version"`
	Base          []string  `json:"base"`
	Profiles      []Profile `json:"profiles"`
}

type RuleKind string

const (
	StaticRule RuleKind = "static"
	EventRule  RuleKind = "event"
)

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Condition: либо один предикат, либо all/any/not. Исполнитель появится в П9.
type Condition struct {
	Field string          `json:"field,omitempty"`
	Op    string          `json:"op,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
	All   []Condition     `json:"all,omitempty"`
	Any   []Condition     `json:"any,omitempty"`
	Not   *Condition      `json:"not,omitempty"`
}
type Rule struct {
	ID            string          `json:"id"`
	IncidentTypes []IncidentClass `json:"incident_types"`
	Kind          RuleKind        `json:"kind"`
	Condition     Condition       `json:"condition"`
	Severity      Severity        `json:"severity"`
	Technique     string          `json:"technique"`
}
type RuleSet struct {
	FormatVersion string `json:"format_version"`
	Rules         []Rule `json:"rules"`
}
