package guidance

import "bininspect/internal/analyzer/provenance"

// selectExecution adapts a structured validation plan
// to the existing reporting interface.
//
// Backend selection will be separated in Phase 4.
func selectExecution(
	ctx *Context,
	subject Subject,
	input *InputEvidence,
) *ExecutionMethod {
	method := &ExecutionMethod{
		Kind:   ExecutionUnavailable,
		Name:   "Further investigation",
		Tool:   "Manual review",
		Status: "Insufficient evidence",
		Reason: "No specialized validation method established.",
	}

	switch subject.Kind {
	case KindHardening:
		method.Kind = ExecutionELF
		method.Name = "ELF security inspection"
		method.Tool = "readelf"
		method.Status = "Static validation"
		method.Reason =
			"Inspect the reported ELF security property."

		return method

	case KindAPIImport:
		method.Kind = ExecutionELF
		method.Name = "Symbol and relocation inspection"
		method.Tool = "readelf"
		method.Status = "Static validation"
		method.Reason =
			"The imported API has no confirmed executable call site."

		return method

	case KindAPICall:
		// Continue with call-specific recommendations.

	default:
		return method
	}

	if ctx == nil || !subject.HasLocation {
		method.Reason =
			"Insufficient call-site or binary evidence."

		return method
	}

	if ctx.IsRelocatable() {
		method.Kind = ExecutionObject
		method.Name = "Object inspection"
		method.Tool = "readelf"
		method.Status = "Static validation"
		method.Reason =
			"The target is a relocatable object."

		return method
	}

	if !executionCandidate(ctx) {
		method.Kind = ExecutionELF
		method.Name = "Binary inspection"
		method.Tool = "readelf"
		method.Status = "Static validation"
		method.Reason =
			"Standalone executable classification is not established."

		return method
	}

	method.Kind = ExecutionDebugger
	method.Name = "Runtime inspection"
	method.Tool = "GDB / LLDB"
	method.Status = "Manual verification required"
	method.InputChannel = "unknown"
	method.Reason =
		"Inspect the reported operation and its input requirements."

	method.Prerequisites = []string{
		"Authorized isolated test environment.",
		"Compatible inspection tools and architecture.",
	}

	if input != nil &&
		input.Status == InputSourceReference &&
		normalizedAPI(input.API) ==
			normalizedAPI(subject.API) {

		method.InputChannel = string(input.Channel)
	}

	switch normalizedAPI(subject.API) {
	case "gets":
		if method.InputChannel ==
			string(provenance.ChannelStdin) {

			method.Kind = ExecutionStdin
			method.Name = "Standard input validation"
			method.Tool = "printf / Python 3"
			method.Status = "Candidate validation method"
			method.Reason =
				"The observed API consumes line-oriented standard input. Python supports byte-exact input when required."

			method.Prerequisites = append(
				method.Prerequisites,
				"Confirm input reachability and destination capacity.",
			)
		}

	case "strcpy", "strcat":
		method.Reason =
			"Inspect source and destination memory constraints."

	case "sprintf", "vsprintf":
		method.Reason =
			"Inspect format arguments and destination capacity."

	case "scanf", "sscanf", "fscanf":
		method.Reason =
			"Inspect format requirements and destination objects."
	}

	return method
}
