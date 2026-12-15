package model

import (
	"encoding/json"
	"fmt"
	"time"
)

type TaskStatus string

const (
	Planned    TaskStatus = "PLANNED"
	Skipped    TaskStatus = "SKIPPED"
	Collecting TaskStatus = "COLLECTING"
	Failed     TaskStatus = "FAILED"
	Stored     TaskStatus = "STORED"
	Verified   TaskStatus = "VERIFIED"
	Corrupted  TaskStatus = "CORRUPTED"
	Analyzed   TaskStatus = "ANALYZED"
)

type IntegrityStatus string

const (
	Unchecked          IntegrityStatus = "unchecked"
	IntegrityOK        IntegrityStatus = "verified"
	IntegrityCorrupted IntegrityStatus = "corrupted"
)

type IntegrityCheck struct {
	Status    IntegrityStatus `json:"status"`
	CheckedAt *time.Time      `json:"checked_at"`
	Reason    string          `json:"reason,omitempty"`
}
type Applicability string

const (
	Applicable    Applicability = "applicable"
	NotApplicable Applicability = "not_applicable"
)

type ExcludedType struct {
	TypeID        string        `json:"type_id"`
	Applicability Applicability `json:"applicability"`
	Reason        string        `json:"reason"`
}

// Неприменимый тип не создаёт задачу. Применимый, но недоступный даёт SKIPPED.
type ObjectRef struct {
	Kind      Granularity `json:"kind"`
	ID        string      `json:"id"`
	NodeID    string      `json:"node_id"`
	Namespace *string     `json:"namespace"`
}

func (o ObjectRef) Key() string {
	namespace := ""
	if o.Namespace != nil {
		namespace = *o.Namespace
	}
	b, _ := json.Marshal([4]string{string(o.Kind), o.NodeID, namespace, o.ID})
	return string(b)
}

type PriorityKey struct {
	Rank      int    `json:"rank"`
	Secondary int    `json:"secondary"`
	TypeID    string `json:"type_id"`
	ObjectID  string `json:"object_id"`
}
type CollectionTask struct {
	ID                  string       `json:"id"`
	TypeID              string       `json:"type_id"`
	Object              ObjectRef    `json:"object"`
	Status              TaskStatus   `json:"status"`
	Priority            PriorityKey  `json:"priority"`
	TimeoutSeconds      int          `json:"timeout_seconds"`
	StartedAt           *time.Time   `json:"started_at"`
	EndedAt             *time.Time   `json:"ended_at"`
	ArtifactID          *string      `json:"artifact_id"`
	Reason              string       `json:"reason,omitempty"`
	MissingCapabilities []Capability `json:"missing_capabilities,omitempty"`
	MissingPrivileges   []Privilege  `json:"missing_privileges,omitempty"`
}

// OptionalID различает неизвестное и неприменимое значение явно.
type ValueState string

const (
	Known        ValueState = "known"
	Unknown      ValueState = "unknown"
	Inapplicable ValueState = "not_applicable"
)

type OptionalID struct {
	State  ValueState `json:"state"`
	Value  *string    `json:"value"`
	Reason string     `json:"reason,omitempty"`
}

func (v OptionalID) Validate() error {
	switch v.State {
	case Known:
		if v.Value == nil || *v.Value == "" || v.Reason != "" {
			return fmt.Errorf("known требует непустое value без reason")
		}
	case Unknown, Inapplicable:
		if v.Value != nil || v.Reason == "" {
			return fmt.Errorf("unknown/not_applicable требует null и причину")
		}
	default:
		return fmt.Errorf("неизвестное состояние идентификатора")
	}
	return nil
}

type ContainerContext struct {
	NodeID      string     `json:"node_id"`
	BootID      string     `json:"boot_id"`
	ContainerID OptionalID `json:"container_id"`
	PodUID      OptionalID `json:"pod_uid"`
	Namespace   OptionalID `json:"namespace"`
	ImageDigest OptionalID `json:"image_digest"`
}
type TimeReference struct {
	Reference          string   `json:"reference"`
	OffsetSeconds      *float64 `json:"offset_seconds"`
	UncertaintySeconds *float64 `json:"uncertainty_seconds"`
	Method             string   `json:"method"`
}

// Consistency описывает наблюдения за источником независимо от проверки SHA-256.
type Consistency struct {
	Status     string         `json:"consistency_status"`
	Changes    map[string]int `json:"changes_detected"`
	Retries    int            `json:"retry_count"`
	DurationUS int64          `json:"collection_duration_us"`
}

type Provenance struct {
	Consistency    *Consistency     `json:"consistency,omitempty"`
	Source         string           `json:"source"`
	Representation string           `json:"representation"`
	Method         string           `json:"method"`
	Collector      string           `json:"collector"`
	ToolVersion    string           `json:"tool_version"`
	Context        ContainerContext `json:"context"`
	TimeReference  TimeReference    `json:"time_reference"`
	Limitations    []string         `json:"limitations"`
}
type Artifact struct {
	ID            string         `json:"id"`
	TaskID        string         `json:"task_id"`
	TypeID        string         `json:"type_id"`
	Object        ObjectRef      `json:"object"`
	RawRef        string         `json:"raw_ref"`
	Size          int64          `json:"size"`
	HashAlgorithm string         `json:"hash_algorithm"`
	SHA256        string         `json:"sha256"`
	StartedAt     time.Time      `json:"started_at"`
	EndedAt       time.Time      `json:"ended_at"`
	Status        TaskStatus     `json:"status"`
	Integrity     IntegrityCheck `json:"integrity"`
	Provenance    Provenance     `json:"provenance"`
}
type CapabilityObservation struct {
	Capability     Capability `json:"capability"`
	Available      bool       `json:"available"`
	Reason         string     `json:"reason"`
	PeriodComplete *bool      `json:"period_complete"`
}
type Environment struct {
	Platform      Platform                `json:"platform"`
	NodeID        string                  `json:"node_id"`
	BootID        string                  `json:"boot_id"`
	Objects       []ObjectRef             `json:"objects"`
	Capabilities  []CapabilityObservation `json:"capabilities"`
	TimeReference TimeReference           `json:"time_reference"`
}
type SessionHeader struct {
	Workers       int              `json:"workers,omitempty"`
	FormatVersion string           `json:"format_version"`
	SessionID     string           `json:"session_id"`
	CreatedAt     time.Time        `json:"created_at"`
	Descriptor    PublicDescriptor `json:"descriptor"`
	Catalog       Catalog          `json:"catalog"`
	Profiles      Profiles         `json:"profiles"`
	Environment   Environment      `json:"environment"`
	ExcludedTypes []ExcludedType   `json:"excluded_types"`
}
type ManifestEntry struct {
	SessionID    string          `json:"session_id"`
	Sequence     uint64          `json:"seq"`
	Payload      json.RawMessage `json:"payload"`
	PreviousHash string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
}
type CollectionSession struct {
	Header         SessionHeader    `json:"header"`
	Queue          []CollectionTask `json:"queue"`
	Artifacts      []Artifact       `json:"artifacts"`
	Manifest       []ManifestEntry  `json:"manifest"`
	CollectionRoot ManifestRoot     `json:"collection_root"`
	AnalysisRoot   *ManifestRoot    `json:"analysis_root"`
}
type VerificationResult struct {
	DerivedFiles        map[string]IntegrityCheck `json:"derived_files"`
	SessionID           string                    `json:"session_id"`
	Scope               string                    `json:"scope"`
	CustodyOK           bool                      `json:"custody_ok"`
	UnanchoredTail      bool                      `json:"unanchored_tail"`
	Pending             []string                  `json:"pending"`
	IncompleteArtifacts []string                  `json:"incomplete_artifacts"`
	ManifestOK          bool                      `json:"manifest_ok"`
	VerifiedRoot        ManifestRoot              `json:"verified_root"`
	Artifacts           map[string]IntegrityCheck `json:"artifacts"`
	Limitations         []string                  `json:"limitations"`
}

// TrustedRoot хранится вне сессии и передаётся проверке как доверенная контрольная точка.
type TrustedRoot struct {
	FormatVersion  string       `json:"format_version"`
	SessionID      string       `json:"session_id"`
	Phase          string       `json:"phase"`
	ManifestRoot   ManifestRoot `json:"manifest_root"`
	CollectionRoot ManifestRoot `json:"collection_root"`
}
type AnalysisResult struct {
	Inputs      map[string]string `json:"inputs"`
	Rules       RuleSet           `json:"rules"`
	Evaluations []Evaluation      `json:"evaluations"`
	Events      []Event           `json:"events"`
	Graph       ProvenanceGraph   `json:"graph"`
	Findings    []Finding         `json:"findings"`
	Limitations []string          `json:"limitations"`
}
type ManifestPayload struct {
	Kind     string           `json:"kind"`
	Task     *CollectionTask  `json:"task,omitempty"`
	Artifact *Artifact        `json:"artifact,omitempty"`
	Custody  *CustodyRecord   `json:"custody,omitempty"`
	Report   *ReportReference `json:"report,omitempty"`
	Analysis *ReportReference `json:"analysis,omitempty"`
}
type CustodyRecord struct {
	ArtifactID   string    `json:"artifact_id"`
	Time         time.Time `json:"time"`
	Operation    string    `json:"operation"`
	Actor        string    `json:"actor"`
	ObservedHash string    `json:"observed_hash"`
}
type ProcessIdentity struct {
	NodeID     string `json:"node_id"`
	BootID     string `json:"boot_id"`
	PID        uint32 `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
}
type TimeQuality string

const (
	ExactTime     TimeQuality = "exact"
	DerivedTime   TimeQuality = "derived"
	CollectedTime TimeQuality = "collected"
)

type AttributionStatus string

const (
	UniqueAttribution     AttributionStatus = "unique"
	UnresolvedAttribution AttributionStatus = "unresolved"
	AmbiguousAttribution  AttributionStatus = "ambiguous"
)

type Attribution struct {
	Status      AttributionStatus `json:"status"`
	ContainerID *string           `json:"container_id"`
	Candidates  []string          `json:"candidates"`
	Reasons     []string          `json:"reasons"`
}
type SourcePosition struct {
	ByteOffset int64   `json:"byte_offset"`
	Line       *uint64 `json:"line"`
}
type Event struct {
	ID               string                     `json:"id"`
	SourceArtifactID string                     `json:"source_artifact_id"`
	SourcePosition   SourcePosition             `json:"source_position"`
	OriginalTime     string                     `json:"original_time"`
	Time             *time.Time                 `json:"time"`
	TimeQuality      TimeQuality                `json:"time_quality"`
	Level            Level                      `json:"level"`
	Action           string                     `json:"action"`
	Subject          string                     `json:"subject"`
	Object           string                     `json:"object"`
	IDs              map[string]string          `json:"ids"`
	Attributes       map[string]json.RawMessage `json:"attributes"`
	Attribution      Attribution                `json:"attribution"`
}
type RelationKind string

const (
	EventProcess    RelationKind = "event_process"
	EventContainer  RelationKind = "event_container"
	EventPod        RelationKind = "event_pod"
	EventNode       RelationKind = "event_node"
	ProcessCgroup   RelationKind = "process_cgroup"
	CgroupContainer RelationKind = "cgroup_container"
	ContainerPod    RelationKind = "container_pod"
	ContainerNode   RelationKind = "container_node"
	PodNamespace    RelationKind = "pod_namespace"
	ContainerImage  RelationKind = "container_image"
)

type BindingFact struct {
	From             ObjectRef    `json:"from"`
	To               ObjectRef    `json:"to"`
	Kind             RelationKind `json:"kind"`
	ValidFrom        *time.Time   `json:"valid_from"`
	ValidTo          *time.Time   `json:"valid_to"`
	SourceArtifactID string       `json:"source_artifact_id"`
}
type ProvenanceGraph struct {
	Vertices  []ObjectRef   `json:"vertices"`
	Relations []BindingFact `json:"relations"`
}
type TruthValue string

const (
	True          TruthValue = "true"
	False         TruthValue = "false"
	Indeterminate TruthValue = "unknown"
)

type Finding struct {
	Target          string         `json:"target"`
	Evidence        map[string]any `json:"evidence"`
	ID              string         `json:"id"`
	RuleID          string         `json:"rule_id"`
	EventIDs        []string       `json:"event_ids"`
	SourceArtifacts []string       `json:"source_artifacts"`
	ContextID       *string        `json:"context_id"`
	From            *time.Time     `json:"from"`
	To              *time.Time     `json:"to"`
	Limitations     []string       `json:"limitations"`
}

// Ratio.Value=nil означает «не определено», а не нулевую долю.
type Ratio struct {
	Numerator   uint64   `json:"numerator"`
	Denominator uint64   `json:"denominator"`
	Value       *float64 `json:"value"`
}

func NewRatio(numerator, denominator uint64) (Ratio, error) {
	if numerator > denominator {
		return Ratio{}, fmt.Errorf("числитель доли больше знаменателя")
	}
	r := Ratio{Numerator: numerator, Denominator: denominator}
	if denominator > 0 {
		v := float64(numerator) / float64(denominator)
		r.Value = &v
	}
	return r, nil
}

type ManifestRoot struct {
	Sequence uint64 `json:"seq"`
	Root     string `json:"root"`
}
type ReportReference struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Evaluation struct {
	RuleID          string   `json:"rule_id"`
	Matches         uint64   `json:"matches"`
	Negative        uint64   `json:"negative"`
	Unknown         uint64   `json:"unknown"`
	UnknownExamples []string `json:"unknown_examples,omitempty"`
}
type Report struct {
	Evaluations      []Evaluation      `json:"evaluations"`
	Analysis         ReportReference   `json:"analysis"`
	FormatVersion    string            `json:"format_version"`
	SessionID        string            `json:"session_id"`
	Descriptor       PublicDescriptor  `json:"descriptor"`
	Environment      Environment       `json:"environment"`
	Artifacts        []Artifact        `json:"artifacts"`
	Tasks            []CollectionTask  `json:"tasks"`
	ExcludedTypes    []ExcludedType    `json:"excluded_types"`
	Custody          []CustodyRecord   `json:"custody"`
	Timeline         []Event           `json:"timeline"`
	Findings         []Finding         `json:"findings"`
	Rules            RuleSet           `json:"rules"`
	Coverage         Ratio             `json:"coverage"`
	CoverageByLevel  map[Level]Ratio   `json:"coverage_by_level"`
	CoverageByReason map[string]uint64 `json:"coverage_by_reason"`
	Attribution      Ratio             `json:"attribution"`
	CollectionRoot   ManifestRoot      `json:"collection_root"`
	AnalysisRoot     *ManifestRoot     `json:"analysis_root"`
	Limitations      []string          `json:"limitations"`
	VerifiedRoot     ManifestRoot      `json:"verified_root"`
}
