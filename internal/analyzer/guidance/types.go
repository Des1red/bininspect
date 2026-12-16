package guidance

import (
	"debug/elf"

	"bininspect/internal/analyzer/cfg"
	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/functions"
	"bininspect/internal/analyzer/provenance"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

// Location uniquely identifies a location within the
// analyzed binary, including section-relative ELF objects.
type Location struct {
	Section int
	Address uint64
}

// TraceStatus describes the availability of reliable
// call-site attribution.
type TraceStatus string

const (
	TraceMissing   TraceStatus = "missing"
	TraceUnique    TraceStatus = "unique"
	TraceAmbiguous TraceStatus = "ambiguous"
)

// CallEvidence represents available call-site evidence.
// Trace is meaningful only when Status is TraceUnique.
type CallEvidence struct {
	Status TraceStatus
	Trace  dataflow.CallTrace
	Count  int
}

// Context contains existing analysis results used to
// generate evidence-based manual validation guidance.
//
// Analysis results are borrowed and must be treated
// as read-only.
type Context struct {
	Info         binary.Info
	ELFType      elf.Type
	Graphs       []cfg.Graph
	Functions    []functions.Function
	DataFlow     dataflow.Result
	Security     security.Result
	InputSources provenance.Result

	callTraces   map[Location][]dataflow.CallTrace
	inputSources map[provenance.Location]provenance.Source
}

// Kind identifies the class of finding independently
// of its display title or generated ID.
type Kind string

const (
	KindUnknown   Kind = ""
	KindAPICall   Kind = "api-call"
	KindAPIImport Kind = "api-import"
	KindHardening Kind = "hardening"
)

// Subject contains the finding information required
// by the guidance engine.
//
// Keeping this type independent of findings.Finding
// avoids circular package dependencies.
type Subject struct {
	ID             string
	Kind           Kind
	API            string
	Title          string
	Description    string
	Recommendation string

	Location    Location
	HasLocation bool
}

// ManualGuidance describes an evidence-based manual
// validation procedure, not a verified runtime exploit.
type ManualGuidance struct {
	Status      string
	Hypothesis  string
	Steps       []string
	Expected    string
	Limitations string

	Evidence        []string
	MissingEvidence []string
	Input           *InputEvidence

	// Legacy compatibility fields.
	CandidateDistance    int64
	HasCandidateDistance bool

	Plan      *ValidationPlan
	Execution *ExecutionMethod
}

type ExecutionKind string

const (
	ExecutionUnavailable ExecutionKind = "unavailable"
	ExecutionStdin       ExecutionKind = "stdin"
	ExecutionDebugger    ExecutionKind = "debugger"
	ExecutionELF         ExecutionKind = "elf-inspection"
	ExecutionObject      ExecutionKind = "object-inspection"
)

// ExecutionMethod describes a candidate manual
// validation method and its prerequisites.
type ExecutionMethod struct {
	Kind          ExecutionKind
	Name          string
	Tool          string
	InputChannel  string
	Status        string
	Reason        string
	Prerequisites []string
}

type InputStatus string

const (
	InputUnresolved InputStatus = "unresolved"

	InputSourceReference InputStatus = "source-reference"
)

// InputEvidence describes input-related observations.
//
// A matching source reference establishes API semantics,
// not runtime reachability or data propagation.
type InputEvidence struct {
	Status  InputStatus
	Channel provenance.Channel
	API     string
	Source  provenance.EvidenceKind
	Reason  string
}

type ValidationObjective string

const (
	ObjectiveInvestigateInput ValidationObjective = "investigate-input"
	ObjectiveVerifyOperation  ValidationObjective = "verify-operation"
	ObjectiveVerifyHardening  ValidationObjective = "verify-hardening"
	ObjectiveResolveReference ValidationObjective = "resolve-reference"
	ObjectiveManualReview     ValidationObjective = "manual-review"
)

type ValidationAction string

const (
	ActionManualReview     ValidationAction = "manual-review"
	ActionInspectELF       ValidationAction = "inspect-elf"
	ActionInspectObject    ValidationAction = "inspect-object"
	ActionInspectOperation ValidationAction = "inspect-operation"
	ActionBaselineInput    ValidationAction = "baseline-input"
)

type ValidationStatus string

const (
	ValidationStatic      ValidationStatus = "static-validation"
	ValidationCandidate   ValidationStatus = "candidate-validation"
	ValidationNeedsReview ValidationStatus = "requires-review"
)

// ValidationPlan describes a verification procedure
// independently of the tools used to perform it.
type ValidationPlan struct {
	Objective ValidationObjective
	Action    ValidationAction
	Status    ValidationStatus

	Channel provenance.Channel

	Reason          string
	Prerequisites   []string
	MissingEvidence []string
	Expected        string

	// CommandAllowed indicates that an example
	// validation command may be rendered.
	// It does not authorize automatic execution.
	CommandAllowed bool
}
