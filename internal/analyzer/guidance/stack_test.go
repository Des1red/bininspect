package guidance

import (
	"testing"

	"bininspect/internal/analyzer/dataflow"
)

func TestStackContextEvidence(t *testing.T) {
	trace := dataflow.CallTrace{
		Function: "example",
		Section:  4,
		Address:  0x1000,
		Target:   "strcpy",

		Arguments: []dataflow.Argument{
			{
				Position: 1,
				Location: "rdi",

				Value: dataflow.Value{
					Kind: "stack-address",
				},
			},
		},
	}

	ctx := evidenceContext(
		[]dataflow.CallTrace{trace},
	)

	ctx.DataFlow.Stack = []dataflow.StackUse{
		{
			Function:      "example",
			Section:       4,
			MaxDepthBytes: 96,
			Partial:       true,

			Accesses: dataflow.StackAccessSummary{
				AddressExpressions:  2,
				ReadInstructions:    3,
				WriteInstructions:   2,
				CompareInstructions: 1,
			},
		},
	}

	guide := Generate(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "strcpy",

			Location: Location{
				Section: 4,
				Address: 0x1000,
			},

			HasLocation: true,
		},
	)

	for _, expected := range []string{
		"Recovered function stack depth: 96",
		"Modeled stack address expressions: 2",
		"Modeled stack memory read instructions: 3",
		"Modeled stack memory write instructions: 2",
		"Stack-memory comparison instructions",
	} {
		if !evidenceContains(
			guide.Evidence,
			expected,
		) {
			t.Fatalf("missing evidence: %s", expected)
		}
	}

	if !evidenceContains(
		guide.MissingEvidence,
		"Complete stack-state recovery",
	) {
		t.Fatal("partial recovery limitation missing")
	}

	if guide.HasCandidateDistance {
		t.Fatal("unsupported overwrite distance asserted")
	}
}

func TestStackContextDifferentSection(t *testing.T) {
	ctx := &Context{
		DataFlow: dataflow.Result{
			Stack: []dataflow.StackUse{
				{
					Function:      "example",
					Section:       5,
					MaxDepthBytes: 96,
				},
			},
		},
	}

	trace := dataflow.CallTrace{
		Function: "example",
		Section:  4,

		Arguments: []dataflow.Argument{
			{
				Position: 1,

				Value: dataflow.Value{
					Kind: "stack-address",
				},
			},
		},
	}

	guide := &ManualGuidance{}

	collectStackContext(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",
		},
		trace,
		guide,
	)

	if len(guide.Evidence) != 0 {
		t.Fatal("unrelated stack context was attributed")
	}
}
