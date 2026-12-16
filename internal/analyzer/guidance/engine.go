package guidance

import "fmt"

// Generate creates manual validation guidance using
// existing analysis results.
//
// It does not execute the target, modify findings,
// or claim that a vulnerability has been verified.
func Generate(
	ctx *Context,
	subject Subject,
) *ManualGuidance {
	guide := &ManualGuidance{
		Status:      "Requires manual verification",
		Hypothesis:  subject.Description,
		Steps:       make([]string, 0, 8),
		Expected:    "",
		Limitations: "",
	}
	collectBinaryEvidence(ctx, guide)
	if guide.Hypothesis == "" {
		guide.Hypothesis = subject.Title
	}

	if guide.Hypothesis == "" {
		guide.Hypothesis =
			"The reported condition requires further review."
	}

	if ctx != nil && ctx.Info.Architecture != "" {
		guide.Steps = append(
			guide.Steps,
			fmt.Sprintf(
				"Review the finding using the target architecture: %s.",
				ctx.Info.Architecture,
			),
		)
	}

	if subject.HasLocation {
		addLocation(ctx, subject, guide)
	}

	switch subject.Kind {
	case KindAPICall:
		generateAPICall(ctx, subject, guide)

		if rule, ok := apiRule(subject.API); ok {
			applyRule(guide, rule)
		}

	case KindAPIImport:
		generateAPIImport(subject, guide)

	case KindHardening:
		generateHardening(subject, guide)

		if rule, ok := hardeningRule(subject.ID); ok {
			applyRule(guide, rule)
		}

	default:
		generateFallback(guide)
	}
	collectSecurityEvidence(
		ctx,
		subject,
		guide,
	)
	collectInputEvidence(
		ctx,
		subject,
		guide,
	)
	if subject.Recommendation != "" {
		guide.Steps = append(
			guide.Steps,
			"Review remediation: "+subject.Recommendation,
		)
	}

	guide.Plan = buildValidationPlan(
		ctx,
		subject,
		guide,
	)

	guide.Execution = selectExecution(
		ctx,
		subject,
		guide.Input,
	)

	return guide
}

func addLocation(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) {
	addressType := "ELF address"

	if ctx.IsRelocatable() {
		addressType = "section-relative offset"
	}

	guide.Steps = append(
		guide.Steps,
		fmt.Sprintf(
			"Locate the reported instruction in section %d, %s %#x.",
			subject.Location.Section,
			addressType,
			subject.Location.Address,
		),
	)
}

func generateAPICall(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) {
	if subject.API != "" {
		guide.Steps = append(
			guide.Steps,
			fmt.Sprintf(
				"Review the semantics and safety requirements of %s().",
				subject.API,
			),
		)
	}

	if subject.HasLocation {
		addTraceStatus(ctx, subject, guide)
	} else {
		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Confirmed call-site location.",
		)
	}

	collectRequirements(
		subject,
		guide,
	)

	guide.Steps = append(
		guide.Steps,

		"Review the surrounding instructions and argument preparation.",

		"Determine whether the operation satisfies its memory and input constraints.",

		"Where authorized, validate the suspected defect in an isolated test environment.",
	)

	guide.Expected =
		"Evidence confirming or disproving the suspected unsafe operation."

	guide.Limitations =
		"A resolved API reference does not establish a memory-safety violation, runtime reachability, or exploitability."
}

func addTraceStatus(
	ctx *Context,
	subject Subject,
	guide *ManualGuidance,
) {
	if !ctx.HasDataFlow() {
		guide.Steps = append(
			guide.Steps,
			"Data-flow analysis is unavailable; argument values require independent verification.",
		)

		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Architecture-supported argument analysis.",
		)

		return
	}

	evidence := ctx.LookupCall(
		subject.Location,
	)

	switch evidence.Status {
	case TraceUnique:
		trace := evidence.Trace

		if !traceMatchesAPI(
			trace,
			subject.API,
		) {
			guide.MissingEvidence = append(
				guide.MissingEvidence,
				"Agreement between the finding and modeled call target.",
			)

			return
		}

		guide.Steps = append(
			guide.Steps,
			"A unique modeled call trace is available. Review its argument evidence.",
		)

		if trace.Function != "" {
			guide.Evidence = append(
				guide.Evidence,
				"Recovered function: "+
					trace.Function,
			)
		} else {
			guide.MissingEvidence = append(
				guide.MissingEvidence,
				"Recovered function attribution.",
			)
		}

		collectArgumentEvidence(
			subject,
			trace,
			guide,
		)

		collectStackContext(
			ctx,
			subject,
			trace,
			guide,
		)
	case TraceAmbiguous:
		if evidence.Count > 1 {
			guide.Steps = append(
				guide.Steps,
				fmt.Sprintf(
					"Multiple call traces (%d) were found. Resolve the attribution ambiguity before relying on argument values.",
					evidence.Count,
				),
			)
		} else {
			guide.Steps = append(
				guide.Steps,
				"The merged call trace has ambiguous function ownership.",
			)
		}

		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Unambiguous call-site attribution.",
		)

	default:
		guide.Steps = append(
			guide.Steps,
			"No attributable data-flow trace is available. Do not assume argument values.",
		)

		guide.MissingEvidence = append(
			guide.MissingEvidence,
			"Attributable call-site data-flow evidence.",
		)
	}
}

func generateAPIImport(
	subject Subject,
	guide *ManualGuidance,
) {
	guide.Status = "Unconfirmed API reference"

	if subject.API != "" {
		guide.Steps = append(
			guide.Steps,
			fmt.Sprintf(
				"Review the imported symbol %s.",
				subject.API,
			),
		)
	}

	guide.Steps = append(
		guide.Steps,
		"Review symbol references and relocation information.",

		"Determine whether executable code references the imported function.",

		"Assess the safety of any independently confirmed call sites.",
	)

	guide.Expected =
		"Evidence establishing whether the imported function is referenced by executable code."

	guide.Limitations =
		"An imported symbol does not prove that the function is called."

	guide.MissingEvidence = append(
		guide.MissingEvidence,
		"Resolved executable call site.",
		"Runtime reachability of the imported API.",
	)
}

func generateHardening(
	subject Subject,
	guide *ManualGuidance,
) {
	guide.Status = "Static hardening observation"

	guide.Steps = append(
		guide.Steps,
		"Review the ELF metadata associated with this protection.",

		"Confirm whether the protection is applicable to the binary type.",

		"Review the relevant compiler and linker configuration.",
	)

	guide.Expected =
		"Independent confirmation of the reported security property."

	guide.Limitations =
		"A missing mitigation is not itself proof of a vulnerability or runtime exploitability."
}

func generateFallback(
	guide *ManualGuidance,
) {
	guide.Steps = append(
		guide.Steps,
		"Review the original finding and supporting evidence.",

		"Determine what additional analysis is required to validate the reported condition.",
	)

	guide.Expected =
		"Independent confirmation or rejection of the finding."

	guide.Limitations =
		"No specialized validation procedure is currently implemented for this finding category."
}
