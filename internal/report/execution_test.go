package report

import (
	"path/filepath"
	"strings"
	"testing"

	"bininspect/internal/analyzer/guidance"
)

func TestExecutionCommandTarget(t *testing.T) {
	method := &guidance.ExecutionMethod{
		Kind: guidance.ExecutionStdin,
	}

	target := filepath.Join(
		t.TempDir(),
		"example binary",
	)

	command := executionCommand(method, target)

	if !strings.Contains(command, "python3") {
		t.Fatal("missing Python method")
	}

	if !strings.Contains(command, "'"+target+"'") {
		t.Fatal("missing correctly quoted target")
	}

	if strings.Contains(command, "./bin") {
		t.Fatal("hardcoded target detected")
	}
}

func TestExecutionUnavailableCommand(t *testing.T) {
	method := &guidance.ExecutionMethod{
		Kind: guidance.ExecutionUnavailable,
	}

	if executionCommand(method, "example") != "" {
		t.Fatal("unexpected execution command")
	}
}

func TestExecutionControlCharacters(t *testing.T) {
	method := &guidance.ExecutionMethod{
		Kind: guidance.ExecutionDebugger,
	}

	if executionCommand(method, "bad\npath") != "" {
		t.Fatal("unsafe target accepted")
	}
}

func TestShellQuote(t *testing.T) {
	got, ok := shellQuote("example'binary")

	if !ok || got != "'example'\"'\"'binary'" {
		t.Fatalf("incorrect quoting: %q", got)
	}
}
