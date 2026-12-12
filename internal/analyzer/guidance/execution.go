package guidance

import "debug/elf"

func selectExecution(
	ctx *Context,
	subject Subject,
) *ExecutionMethod {
	method := &ExecutionMethod{
		Kind:   ExecutionUnavailable,
		Name:   "Further investigation required",
		Status: "Insufficient evidence",
	}

	if subject.Kind == KindAPIImport {
		method.Reason =
			"No executable call site has been resolved."

		return method
	}

	if subject.Kind == KindHardening {
		return &ExecutionMethod{
			Kind:   ExecutionELF,
			Name:   "ELF metadata inspection",
			Status: "Static validation",
			Reason: "The finding concerns an ELF security property.",
		}
	}

	if subject.Kind != KindAPICall ||
		!subject.HasLocation {
		method.Reason =
			"No suitable call-site evidence is available."

		return method
	}

	if ctx == nil {
		method.Reason =
			"Binary execution context is unavailable."

		return method
	}

	if ctx.IsRelocatable() {
		return &ExecutionMethod{
			Kind:   ExecutionObject,
			Name:   "Relocatable object inspection",
			Status: "Static validation",
			Reason: "The target is not a linked executable.",
		}
	}

	if !executionCandidate(ctx) {
		method.Reason =
			"Standalone executable classification is not established."

		return method
	}

	switch normalizedAPI(subject.API) {
	case "gets", "scanf":
		return &ExecutionMethod{
			Kind:         ExecutionStdin,
			Name:         "Python binary stdin",
			InputChannel: "standard input",
			Status:       "Candidate validation method",

			Reason: "The resolved API consumes standard input.",

			Prerequisites: []string{
				"Authorized isolated test environment.",
				"Compatible execution architecture.",
				"Confirm that standard input reaches the reported call.",
				"Determine the expected input format.",
			},
		}

	default:
		return &ExecutionMethod{
			Kind:         ExecutionDebugger,
			Name:         "Debugger inspection",
			InputChannel: "unknown",
			Status:       "Input origin requires investigation",

			Reason: "The API reference does not establish an external input channel.",

			Prerequisites: []string{
				"Authorized isolated test environment.",
				"Compatible debugger and architecture.",
				"Determine the source of the operation's input.",
			},
		}
	}
}

// executionCandidate distinguishes executable ELF
// candidates from relocatable objects and libraries.
//
// It does not guarantee that the host can execute
// the target successfully.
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
