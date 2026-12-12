package guidance

import (
	"fmt"
	"strings"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/security"
)

// normalizedAPI handles the same symbol naming
// conventions as the existing findings engine.
func normalizedAPI(name string) string {
	name = strings.TrimSpace(name)
	name = strings.SplitN(name, "@", 2)[0]

	return strings.TrimPrefix(
		name,
		"__isoc99_",
	)
}

func traceMatchesAPI(
	trace dataflow.CallTrace,
	api string,
) bool {
	return api != "" &&
		normalizedAPI(trace.Target) ==
			normalizedAPI(api)
}

// collectArgumentEvidence correlates modeled arguments
// with their fixed API roles.
func collectArgumentEvidence(
	subject Subject,
	trace dataflow.CallTrace,
	guide *ManualGuidance,
) {
	specs := apiArguments(subject.API)

	if len(specs) == 0 {
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"No argument semantics are registered for this API.",
		)
		return
	}

	for _, spec := range specs {
		arg, found := lookupArgument(
			trace.Arguments,
			spec.Position,
		)

		if !found ||
			(arg.Value.Kind != "constant" &&
				arg.Value.Kind != "stack-address") {
			guide.MissingEvidence = append(
				guide.MissingEvidence,
				fmt.Sprintf(
					"Argument %d (%s): value not established.",
					spec.Position,
					spec.Role,
				),
			)

			continue
		}

		guide.Evidence = append(
			guide.Evidence,
			fmt.Sprintf(
				"Argument %d (%s): %s; ABI location: %s.",
				spec.Position,
				spec.Role,
				classifyArgument(arg.Value),
				arg.Location,
			),
		)
	}
}

// collectRequirements records information that the
// current abstract data-flow domain does not establish.
func collectRequirements(
	subject Subject,
	guide *ManualGuidance,
) {
	switch subject.API {
	case "gets":
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Destination object capacity.",
			"Effective input-length constraints.",
		)

	case "strcpy":
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Destination object capacity.",
			"Source string length and termination.",
		)

	case "strcat":
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Destination object capacity.",
			"Existing destination string length.",
			"Source string length and termination.",
		)

	case "sprintf", "vsprintf":
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Destination object capacity.",
			"Verified format-string contents.",
			"Complete formatted output length.",
		)

	case "scanf", "sscanf", "fscanf":
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Verified format-string contents.",
			"Destination objects and their capacities.",
			"Conversion-specific argument types.",
		)

	default:
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Operation-specific safety requirements.",
		)
	}

	guide.MissingEvidence = append(
		guide.MissingEvidence,
		"Complete runtime reachability.",
		"Independently verified memory-safety violation.",
	)
}

func appendProtectionEvidence(
	guide *ManualGuidance,
	name string,
	check security.Check,
) {
	status := check.Status

	if status == "" {
		status = "unknown"
	}

	guide.Evidence = append(
		guide.Evidence,
		fmt.Sprintf(
			"%s: %s (static ELF assessment).",
			name,
			status,
		),
	)

	if check.Note != "" {
		guide.Evidence = append(
			guide.Evidence,
			check.Note,
		)
	}
}

// collectSecurityEvidence reports applicable protection
// observations without assuming runtime enforcement
// or coverage of an individual function.
func collectSecurityEvidence(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) {
	if ctx == nil {
		return
	}

	protections := ctx.Security

	switch subject.Kind {
	case KindAPICall:
		appendProtectionEvidence(
			guide,
			"Stack canary",
			protections.Canary,
		)

		appendProtectionEvidence(
			guide,
			"FORTIFY",
			protections.Fortify,
		)

	case KindHardening:
		switch subject.ID {
		case "SEC-EXECSTACK":
			appendProtectionEvidence(
				guide,
				"NX",
				protections.NX,
			)

		case "SEC-RWX":
			appendProtectionEvidence(
				guide,
				"RWX segments",
				protections.RWX,
			)

		case "SEC-NONPIE":
			appendProtectionEvidence(
				guide,
				"PIE",
				protections.PIE,
			)

			appendProtectionEvidence(
				guide,
				"ASLR compatibility",
				protections.ASLR,
			)

		case "SEC-RELRO", "SEC-PARTIAL-RELRO":
			appendProtectionEvidence(
				guide,
				"RELRO",
				protections.RELRO,
			)
		}

		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Runtime enforcement of the reported protection.",
		)
	}
}

func collectBinaryEvidence(
	ctx *Context,
	guide *ManualGuidance,
) {
	if ctx == nil {
		return
	}

	if ctx.Info.Architecture != "" {
		guide.Evidence = append(
			guide.Evidence,
			fmt.Sprintf(
				"Architecture: %s.",
				ctx.Info.Architecture,
			),
		)
	}

	if ctx.Info.Bits > 0 {
		guide.Evidence = append(
			guide.Evidence,
			fmt.Sprintf(
				"Binary word size: %d bits.",
				ctx.Info.Bits,
			),
		)
	}

	if ctx.ELFType != 0 {
		guide.Evidence = append(
			guide.Evidence,
			fmt.Sprintf(
				"ELF type: %s.",
				ctx.ELFType,
			),
		)
	}
}
