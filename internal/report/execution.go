package report

import (
	"path/filepath"
	"strings"
	"unicode"

	"bininspect/internal/analyzer/findings"
	"bininspect/internal/analyzer/guidance"
)

// shellQuote produces a POSIX shell argument.
// Control characters are rejected to avoid unsafe
// terminal and report output.
func shellQuote(value string) (string, bool) {
	if value == "" {
		return "", false
	}

	for _, r := range value {
		if unicode.IsControl(r) {
			return "", false
		}
	}

	return "'" +
		strings.ReplaceAll(value, "'", "'\"'\"'") +
		"'", true
}

func executionCommand(
	method *guidance.ExecutionMethod,
	target string,
) string {
	if method == nil || target == "" {
		return ""
	}

	absolute, err := filepath.Abs(target)
	if err != nil {
		return ""
	}

	quoted, ok := shellQuote(absolute)
	if !ok {
		return ""
	}

	switch method.Kind {
	case guidance.ExecutionStdin:
		// Baseline input only. This does not claim
		// to reproduce a memory-safety violation.
		return `python3 -c 'import sys; sys.stdout.buffer.write(b"test\n")' | ` +
			quoted

	case guidance.ExecutionDebugger:
		return "gdb --args " + quoted

	case guidance.ExecutionELF:
		return "readelf -W -h -l -d -- " +
			quoted

	case guidance.ExecutionObject:
		return "readelf -W -r -s -- " +
			quoted

	default:
		return ""
	}
}

func executionRows(
	guide *findings.ManualGuidance,
	target string,
) []string {
	if guide == nil || guide.Execution == nil {
		return nil
	}

	method := guide.Execution

	rows := []string{
		"",
		"EXECUTION METHOD",
		"Method: " + method.Name,
		"Status: " + method.Status,
	}

	if method.InputChannel != "" {
		rows = append(
			rows,
			"Input channel: "+method.InputChannel,
		)
	}

	if method.Reason != "" {
		rows = append(
			rows,
			"Reason: "+method.Reason,
		)
	}

	rows = appendGuidanceSection(
		rows,
		"PREREQUISITES",
		method.Prerequisites,
	)

	command := executionCommand(
		method,
		target,
	)

	if command != "" {
		rows = append(
			rows,
			"",
			"EXAMPLE VALIDATION COMMAND",
			command,
			"Run only in an authorized test environment.",
		)
	}

	return rows
}
