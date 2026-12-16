package report

import (
	"path/filepath"
	"strings"
	"unicode"

	"bininspect/internal/analyzer/findings"
	"bininspect/internal/analyzer/guidance"
)

// shellQuote produces a POSIX shell argument.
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

func executionCommands(
	method *guidance.ExecutionMethod,
	target string,
) []string {
	if method == nil || target == "" {
		return nil
	}

	absolute, err := filepath.Abs(target)
	if err != nil {
		return nil
	}

	quoted, ok := shellQuote(absolute)
	if !ok {
		return nil
	}

	switch method.Kind {
	case guidance.ExecutionStdin:
		return []string{
			`printf '%s\n' 'test' | ` + quoted,

			`python3 -c 'import sys; sys.stdout.buffer.write(b"test\n")' | ` +
				quoted,
		}

	case guidance.ExecutionDebugger:
		return []string{
			`gdb -nx -iex 'set auto-load off' --args ` +
				quoted,

			"lldb --no-lldbinit --file " +
				quoted,
		}

	case guidance.ExecutionELF:
		return []string{
			"readelf -W -h -l -d -s -r -- " +
				quoted,
		}

	case guidance.ExecutionObject:
		return []string{
			"readelf -W -h -r -s -- " +
				quoted,
		}

	default:
		return nil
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
		"RECOMMENDED VALIDATION",
		"Method: " + method.Name,
		"Tool: " + method.Tool,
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

	commands := executionCommands(
		method,
		target,
	)

	rows = appendGuidanceSection(
		rows,
		"EXAMPLE VALIDATION COMMANDS",
		commands,
	)

	if len(commands) > 0 {
		rows = append(
			rows,
			"",
			"Commands are examples, not verified reproductions.",
			"Run only in an authorized isolated environment.",
		)
	}

	return rows
}
