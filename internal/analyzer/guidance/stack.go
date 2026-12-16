package guidance

import (
	"fmt"

	"bininspect/internal/analyzer/dataflow"
)

// collectStackContext associates a stack-backed API
// destination with observations from its recovered
// function.
//
// This is function-level context, not proof that
// separate memory accesses refer to the same object.
func collectStackContext(
	ctx *Context,
	subject Subject,
	trace dataflow.CallTrace,
	guide *ManualGuidance,
) {
	if ctx == nil ||
		guide == nil ||
		trace.Function == "" ||
		trace.Function == "ambiguous owner" {
		return
	}

	hasStackDestination := false

	for _, spec := range apiArguments(
		normalizedAPI(subject.API),
	) {
		if spec.Role != roleDestination {
			continue
		}

		arg, found := lookupArgument(
			trace.Arguments,
			spec.Position,
		)

		if found &&
			arg.Value.Kind == "stack-address" {

			hasStackDestination = true
			break
		}
	}

	if !hasStackDestination {
		return
	}

	var stack dataflow.StackUse
	found := false

	for _, candidate := range ctx.DataFlow.Stack {
		if candidate.Section != trace.Section ||
			candidate.Function != trace.Function {
			continue
		}

		// Function names alone are not necessarily unique.
		if found {
			guide.MissingEvidence = append(
				guide.MissingEvidence,
				"Unambiguous stack-context attribution.",
			)

			return
		}

		stack = candidate
		found = true
	}

	if !found {
		return
	}

	guide.Evidence = append(
		guide.Evidence,

		fmt.Sprintf(
			"Recovered function stack depth: %d bytes; not an individual object capacity.",
			stack.MaxDepthBytes,
		),
	)

	accesses := stack.Accesses

	guide.Evidence = append(
		guide.Evidence,

		fmt.Sprintf(
			"Modeled stack address expressions: %d.",
			accesses.AddressExpressions,
		),

		fmt.Sprintf(
			"Modeled stack memory read instructions: %d.",
			accesses.ReadInstructions,
		),

		fmt.Sprintf(
			"Modeled stack memory write instructions: %d.",
			accesses.WriteInstructions,
		),
	)

	if accesses.CompareInstructions > 0 {
		guide.Evidence = append(
			guide.Evidence,

			fmt.Sprintf(
				"Stack-memory comparison instructions in the recovered function: %d.",
				accesses.CompareInstructions,
			),
		)

		guide.Steps = append(
			guide.Steps,

			"Review stack-object boundaries and determine whether memory accesses can affect program state.",
		)
	}

	if stack.Partial {
		guide.MissingEvidence = append(
			guide.MissingEvidence,

			"Complete stack-state recovery across all modeled paths.",
		)
	}

	guide.MissingEvidence = append(
		guide.MissingEvidence,

		"Independently established relationships between stack memory objects.",
	)
}
