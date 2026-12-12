package guidance

// validationRule describes the verification requirements
// for a class of security findings.
type validationRule struct {
	Steps    []string
	Expected string
}

// applyRule enriches generic guidance without changing
// the original finding or its detection confidence.
func applyRule(
	guide *ManualGuidance,
	rule validationRule,
) {
	if guide == nil {
		return
	}

	guide.Steps = append(
		guide.Steps,
		rule.Steps...,
	)

	if rule.Expected != "" {
		guide.Expected = rule.Expected
	}
}

// apiRule selects a validation procedure using the
// normalized API name supplied by the findings engine.
func apiRule(name string) (validationRule, bool) {
	switch name {
	case "gets":
		return unboundedInputRule(), true

	case "strcpy":
		return stringCopyRule(), true

	case "strcat":
		return stringAppendRule(), true

	case "sprintf", "vsprintf":
		return formattedOutputRule(), true

	case "scanf", "sscanf", "fscanf":
		return formattedInputRule(), true

	default:
		return validationRule{}, false
	}
}

// hardeningRule selects a procedure using a stable
// finding identifier, not its human-readable title.
func hardeningRule(id string) (validationRule, bool) {
	switch id {
	case "SEC-EXECSTACK":
		return executableStackRule(), true

	case "SEC-RWX":
		return writableExecutableRule(), true

	case "SEC-NONPIE":
		return nonPIERule(), true

	case "SEC-RELRO":
		return missingRELRORule(), true

	case "SEC-PARTIAL-RELRO":
		return partialRELRORule(), true

	default:
		return validationRule{}, false
	}
}
