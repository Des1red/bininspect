package guidance

import (
	"debug/elf"
	"testing"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

func TestContextLookupCall(t *testing.T) {
	flow := dataflow.Result{
		Supported: true,

		Calls: []dataflow.CallTrace{
			{
				Function: "main",
				Section:  4,
				Address:  0x20,
				Target:   "gets",
			},
			{
				Function: "copy",
				Section:  5,
				Address:  0x20,
				Target:   "strcpy",
			},
		},
	}

	ctx := NewContext(
		binary.Info{},
		elf.ET_REL,
		nil,
		nil,
		flow,
		security.Result{},
	)

	first := ctx.LookupCall(Location{
		Section: 4,
		Address: 0x20,
	})

	if first.Status != TraceUnique {
		t.Fatalf(
			"expected unique trace, got %s",
			first.Status,
		)
	}

	if first.Trace.Target != "gets" {
		t.Fatalf(
			"unexpected target: %s",
			first.Trace.Target,
		)
	}

	second := ctx.LookupCall(Location{
		Section: 5,
		Address: 0x20,
	})

	if second.Status != TraceUnique {
		t.Fatalf(
			"expected unique trace, got %s",
			second.Status,
		)
	}

	if second.Trace.Target != "strcpy" {
		t.Fatalf(
			"unexpected target: %s",
			second.Trace.Target,
		)
	}

	missing := ctx.LookupCall(Location{
		Section: 6,
		Address: 0x20,
	})

	if missing.Status != TraceMissing {
		t.Fatalf(
			"expected missing trace, got %s",
			missing.Status,
		)
	}

	if !ctx.HasDataFlow() {
		t.Fatal("expected data-flow support")
	}

	if !ctx.IsRelocatable() {
		t.Fatal("expected relocatable ELF")
	}
}

func TestContextAmbiguousCall(t *testing.T) {
	flow := dataflow.Result{
		Supported: true,

		Calls: []dataflow.CallTrace{
			{
				Function: "first",
				Section:  4,
				Address:  0x100,
				Target:   "strcpy",
			},
			{
				Function: "second",
				Section:  4,
				Address:  0x100,
				Target:   "strcpy",
			},
		},
	}

	ctx := NewContext(
		binary.Info{},
		elf.ET_EXEC,
		nil,
		nil,
		flow,
		security.Result{},
	)

	got := ctx.LookupCall(Location{
		Section: 4,
		Address: 0x100,
	})

	if got.Status != TraceAmbiguous {
		t.Fatalf(
			"expected ambiguous trace, got %s",
			got.Status,
		)
	}

	if got.Count != 2 {
		t.Fatalf(
			"expected two traces, got %d",
			got.Count,
		)
	}

	if got.Trace.Function != "" {
		t.Fatal(
			"ambiguous lookup returned a selected trace",
		)
	}
}

func TestContextUnsupportedDataFlow(t *testing.T) {
	ctx := NewContext(
		binary.Info{
			Architecture: binary.ArchARM64,
		},
		elf.ET_DYN,
		nil,
		nil,
		dataflow.Result{},
		security.Result{},
	)

	if ctx.HasDataFlow() {
		t.Fatal("unexpected data-flow support")
	}

	if ctx.IsRelocatable() {
		t.Fatal("unexpected relocatable ELF")
	}
}

func TestContextNil(t *testing.T) {
	var ctx *Context

	got := ctx.LookupCall(Location{})

	if got.Status != TraceMissing {
		t.Fatal("expected missing trace")
	}

	if ctx.HasDataFlow() {
		t.Fatal("unexpected data-flow support")
	}

	if ctx.IsRelocatable() {
		t.Fatal("unexpected relocatable ELF")
	}
}
