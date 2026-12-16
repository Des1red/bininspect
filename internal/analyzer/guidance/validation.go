package guidance

import (
	"debug/elf"

	"bininspect/internal/analyzer/provenance"
)

func buildValidationPlan(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) *ValidationPlan {
	plan := &ValidationPlan{
		Objective: ObjectiveManualReview,
		Action:    ActionManualReview,
		Status:    ValidationNeedsReview,
		Channel:   provenance.ChannelUnknown,

		Reason: "No specialized validation procedure is established.",

		Expected: "Independent review of the reported condition.",
	}

	if guide != nil {
		plan.MissingEvidence = append(
			[]string(nil),
			guide.MissingEvidence...,
		)
	}

	switch subject.Kind {
	case KindHardening:
		planHardening(plan)
		return plan

	case KindAPIImport:
		planImport(plan)
		return plan

	case KindAPICall:
		planAPICall(
			ctx,
			subject,
			guide,
			plan,
		)

		return plan

	default:
		return plan
	}
}

func planHardening(plan *ValidationPlan) {
	plan.Objective = ObjectiveVerifyHardening
	plan.Action = ActionInspectELF
	plan.Status = ValidationStatic
	plan.CommandAllowed = true

	plan.Reason =
		"The finding describes a static ELF security property."

	plan.Expected =
		"Independent confirmation or rejection of the reported ELF property."
}

func planImport(plan *ValidationPlan) {
	plan.Objective = ObjectiveResolveReference

	plan.Reason =
		"No executable call site has been resolved."

	plan.Expected =
		"Evidence establishing whether executable code references the imported API."

	plan.Prerequisites = []string{
		"Review symbol references and relocation information.",
		"Resolve a corresponding executable call site.",
	}
}

func planAPICall(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
	plan *ValidationPlan,
) {
	plan.Objective = ObjectiveVerifyOperation

	if !subject.HasLocation {
		plan.Reason =
			"The finding has no resolved call-site location."

		return
	}

	if ctx == nil {
		plan.Reason =
			"The binary analysis context is unavailable."

		return
	}

	if ctx.IsRelocatable() {
		planObject(plan)
		return
	}

	if !executionCandidate(ctx) {
		plan.Action = ActionInspectELF
		plan.Status = ValidationStatic
		plan.CommandAllowed = true

		plan.Reason =
			"Standalone executable classification is not established."

		plan.Expected =
			"Independent inspection of the binary and its execution requirements."

		return
	}

	// Start with an inspection procedure rather than
	// assuming that external input reaches the finding.
	plan.Action = ActionInspectOperation
	plan.Status = ValidationNeedsReview
	plan.CommandAllowed = true

	plan.Prerequisites = []string{
		"Authorized isolated test environment.",
		"Compatible inspection tools and architecture.",
	}

	plan.Expected =
		"Evidence establishing the operation's input requirements and memory-safety constraints."

	if guide == nil ||
		guide.Input == nil ||
		guide.Input.Status != InputSourceReference {

		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"No matching input-source evidence is available."

		return
	}

	input := guide.Input

	if normalizedAPI(input.API) !=
		normalizedAPI(subject.API) {

		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"Input evidence disagrees with the reported API."

		return
	}

	plan.Channel = input.Channel

	switch input.Channel {
	case provenance.ChannelStdin:
		planStandardInput(
			subject,
			plan,
		)

	case provenance.ChannelStream:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The stream reference does not establish its external origin."

	case provenance.ChannelDescriptor:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The descriptor's runtime association is unknown."

	case provenance.ChannelSocket:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The socket's runtime input association is unknown."

	case provenance.ChannelMemory:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The memory reference does not establish an external input origin."

	case provenance.ChannelEnvironment:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The environment input requirements remain unverified."

	case provenance.ChannelArguments:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The required command-line argument structure remains unverified."

	default:
		plan.Objective = ObjectiveInvestigateInput

		plan.Reason =
			"The input channel remains unresolved."
	}
}

func planStandardInput(
	subject Subject,
	plan *ValidationPlan,
) {
	// Format-dependent operations need further review
	// before meaningful input examples can be generated.
	if normalizedAPI(subject.API) != "gets" {
		plan.Reason =
			"Standard input is indicated, but its required format remains unverified."

		plan.Prerequisites = append(
			plan.Prerequisites,
			"Establish the expected input format.",
		)

		return
	}

	plan.Action = ActionBaselineInput
	plan.Status = ValidationCandidate

	plan.Reason =
		"A matching line-oriented standard input reference was observed."

	plan.Prerequisites = append(
		plan.Prerequisites,

		"Confirm that the reported call is reachable.",

		"Review destination capacity before supplying input.",

		"Confirm that the target can be executed in isolation.",
	)

	plan.Expected =
		"Observe ordinary input handling; a baseline test does not establish a memory-safety violation."
}

func planObject(plan *ValidationPlan) {
	plan.Action = ActionInspectObject
	plan.Status = ValidationStatic
	plan.CommandAllowed = true

	plan.Reason =
		"The target is a relocatable ELF object."

	plan.Expected =
		"Independent inspection of object code, symbols and relocation records."
}

// executionCandidate distinguishes executable ELF
// candidates from objects and shared libraries.
//
// This is not a host compatibility guarantee.
func executionCandidate(ctx *Context) bool {
	if ctx == nil {
		return false
	}

	switch ctx.ELFType {
	case elf.ET_EXEC:
		return true

	case elf.ET_DYN:
		return ctx.Security.PIE.Status == "enabled" ||
			ctx.Security.PIE.Status == "likely"

	default:
		return false
	}
}
