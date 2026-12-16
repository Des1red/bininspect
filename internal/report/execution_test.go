package report

import (
	"path/filepath"
	"strings"
	"testing"

	"bininspect/internal/analyzer/findings"
	"bininspect/internal/analyzer/guidance"
)

func TestExecutionCommands(t *testing.T) {
	tests := []struct {
		kind guidance.ExecutionKind
		want []string
	}{
		{
			kind: guidance.ExecutionStdin,
			want: []string{
				"printf",
				"python3",
			},
		},
		{
			kind: guidance.ExecutionDebugger,
			want: []string{
				"gdb",
				"lldb",
			},
		},
		{
			kind: guidance.ExecutionELF,
			want: []string{
				"readelf",
			},
		},
		{
			kind: guidance.ExecutionObject,
			want: []string{
				"readelf",
			},
		},
		{
			kind: guidance.ExecutionUnavailable,
			want: nil,
		},
	}

	target := filepath.Join(
		t.TempDir(),
		"example binary",
	)

	quoted, ok := shellQuote(target)
	if !ok {
		t.Fatal("invalid test target")
	}

	for _, test := range tests {
		t.Run(string(test.kind), func(t *testing.T) {
			method := &guidance.ExecutionMethod{
				Kind: test.kind,
			}

			commands := executionCommands(
				method,
				target,
			)

			if len(commands) != len(test.want) {
				t.Fatalf(
					"commands=%v, expected tools=%v",
					commands,
					test.want,
				)
			}

			for i, command := range commands {
				if !strings.HasPrefix(
					command,
					test.want[i]+" ",
				) {
					t.Fatalf(
						"incorrect tool: %s",
						command,
					)
				}

				if !strings.Contains(
					command,
					quoted,
				) {
					t.Fatalf(
						"target missing: %s",
						command,
					)
				}
			}
		})
	}
}

func TestExecutionCommandsInvalidTarget(t *testing.T) {
	method := &guidance.ExecutionMethod{
		Kind: guidance.ExecutionDebugger,
	}

	for _, target := range []string{
		"",
		"bad\npath",
		"bad\x00path",
	} {
		if len(executionCommands(
			method,
			target,
		)) != 0 {
			t.Fatalf(
				"invalid target accepted: %q",
				target,
			)
		}
	}
}

func TestExecutionRecommendation(t *testing.T) {
	guide := &findings.ManualGuidance{
		Execution: &guidance.ExecutionMethod{
			Kind: guidance.ExecutionStdin,

			Name: "Standard input validation",
			Tool: "printf / Python 3",

			InputChannel: "stdin",
			Status:       "Candidate validation method",

			Reason: "Observed standard input reference.",
		},
	}

	target := filepath.Join(
		t.TempDir(),
		"example",
	)

	output := strings.Join(
		executionRows(guide, target),
		"\n",
	)

	for _, expected := range []string{
		"RECOMMENDED VALIDATION",
		"Tool: printf / Python 3",
		"Input channel: stdin",
		"EXAMPLE VALIDATION COMMANDS",
		"printf",
		"python3",
		"not verified reproductions",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("missing %q", expected)
		}
	}
}

func TestExecutionRecommendationNil(t *testing.T) {
	if len(executionRows(nil, "example")) != 0 {
		t.Fatal("unexpected recommendation")
	}

	if len(executionRows(
		&findings.ManualGuidance{},
		"example",
	)) != 0 {
		t.Fatal("unexpected execution method")
	}
}

func TestShellQuote(t *testing.T) {
	got, ok := shellQuote("example'binary")

	if !ok || got != "'example'\"'\"'binary'" {
		t.Fatalf("incorrect quoting: %q", got)
	}
}
