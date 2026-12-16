package guidance

import (
	"fmt"

	"bininspect/internal/analyzer/provenance"
)

// resolveInput correlates a finding with an observed
// input-related reference at the same location.
//
// It does not infer propagation between separate calls.
func resolveInput(
	ctx *Context,
	subject Subject,
) *InputEvidence {
	if subject.Kind != KindAPICall {
		return nil
	}

	input := &InputEvidence{
		Status:  InputUnresolved,
		Channel: provenance.ChannelUnknown,
		API:     normalizedAPI(subject.API),
	}

	if ctx == nil {
		input.Reason =
			"Input analysis context is unavailable."

		return input
	}

	if !subject.HasLocation {
		input.Reason =
			"The finding has no resolved call-site location."

		return input
	}

	source, found := ctx.LookupInputSource(
		subject.Location,
	)

	if !found {
		input.Reason =
			"No matching input-source reference was established."

		return input
	}

	if normalizedAPI(source.API) != input.API {
		input.Reason =
			"The discovered source disagrees with the finding's API."

		return input
	}

	input.Status = InputSourceReference
	input.Channel = source.Channel
	input.Source = source.Evidence

	input.Reason =
		"The input channel follows from the named API's semantics; runtime origin remains unverified."

	return input
}

// collectInputEvidence records input observations
// without claiming that the reported defect is reachable.
func collectInputEvidence(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) {
	if guide == nil {
		return
	}

	input := resolveInput(
		ctx,
		subject,
	)

	guide.Input = input

	if input == nil {
		return
	}

	switch input.Status {
	case InputSourceReference:
		guide.Evidence = append(
			guide.Evidence,
			fmt.Sprintf(
				"Input-related API: %s.",
				input.API,
			),
			fmt.Sprintf(
				"Input channel classification: %s.",
				input.Channel,
			),
			fmt.Sprintf(
				"Input reference evidence: %s.",
				input.Source,
			),
		)

		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Runtime confirmation of the input channel.",
		)

	default:
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Input origin: "+input.Reason,
		)
	}
}
