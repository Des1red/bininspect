package guidance

import (
	"debug/elf"
	"strings"
	"testing"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

func evidenceContains(
	items []string,
	expected string,
) bool {
	return strings.Contains(
		strings.Join(items, "\n"),
		expected,
	)
}

func evidenceContext(
	traces []dataflow.CallTrace,
) *Context {
	return NewContext(
		binary.Info{
			Architecture: binary.ArchX8664,
			Bits:         64,
		},
		elf.ET_DYN,
		nil,
		nil,
		dataflow.Result{
			Supported: true,
			Calls:     traces,
		},
		security.Result{
			Canary: security.Check{
				Status: "detected",
			},
			Fortify: security.Check{
				Status: "not-observed",
			},
		},
	)
}

func TestDynamicArgumentEvidence(t *testing.T) {
	ctx := evidenceContext(
		[]dataflow.CallTrace{
			{
				Function: "copy_input",
				Section:  4,
				Address:  0x1000,
				Target:   "strcpy@GLIBC_2.2.5",

				Arguments: []dataflow.Argument{
					{
						Position: 2,
						Location: "rsi",
					},
					{
						Position: 1,
						Location: "rdi",
						Value: dataflow.Value{
							Kind: "stack-address",
						},
					},
				},
			},
		},
	)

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
		"Recovered function: copy_input",
		"Argument 1 (destination)",
		"modeled stack reference",
		"ABI location: rdi",
		"Stack canary: detected",
		"FORTIFY: not-observed",
	} {
		if !evidenceContains(
			guide.Evidence,
			expected,
		) {
			t.Fatalf(
				"missing evidence: %s",
				expected,
			)
		}
	}

	for _, expected := range []string{
		"Argument 2 (source)",
		"Destination object capacity",
		"Source string length",
	} {
		if !evidenceContains(
			guide.MissingEvidence,
			expected,
		) {
			t.Fatalf(
				"missing uncertainty: %s",
				expected,
			)
		}
	}

	if guide.HasCandidateDistance {
		t.Fatal("unexpected overwrite distance")
	}
}

func TestMergedAmbiguousOwner(t *testing.T) {
	ctx := evidenceContext(
		[]dataflow.CallTrace{
			{
				Function: "ambiguous owner",
				Section:  4,
				Address:  0x1000,
				Target:   "strcpy",
			},
		},
	)

	location := Location{
		Section: 4,
		Address: 0x1000,
	}

	got := ctx.LookupCall(location)

	if got.Status != TraceAmbiguous {
		t.Fatalf(
			"unexpected trace status: %s",
			got.Status,
		)
	}

	guide := Generate(
		ctx,
		Subject{
			Kind:        KindAPICall,
			API:         "strcpy",
			Location:    location,
			HasLocation: true,
		},
	)

	if !evidenceContains(
		guide.MissingEvidence,
		"Unambiguous call-site attribution",
	) {
		t.Fatal("missing ambiguity warning")
	}

	if evidenceContains(
		guide.Evidence,
		"Recovered function:",
	) {
		t.Fatal("ambiguous owner was trusted")
	}
}

func TestMismatchedCallTarget(t *testing.T) {
	ctx := evidenceContext(
		[]dataflow.CallTrace{
			{
				Function: "example",
				Section:  4,
				Address:  0x1000,
				Target:   "strcat",
			},
		},
	)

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

	if !evidenceContains(
		guide.MissingEvidence,
		"Agreement between the finding",
	) {
		t.Fatal("missing target disagreement")
	}

	if evidenceContains(
		guide.Evidence,
		"Recovered function:",
	) {
		t.Fatal("mismatched trace was trusted")
	}
}

func TestArgumentRolePositions(t *testing.T) {
	tests := []struct {
		api      string
		position int
		role     argumentRole
	}{
		{"gets", 1, roleDestination},
		{"strcpy", 2, roleSource},
		{"strcat", 1, roleDestination},
		{"sprintf", 2, roleFormat},
		{"vsprintf", 3, roleArgumentList},
		{"scanf", 1, roleFormat},
		{"sscanf", 2, roleFormat},
		{"fscanf", 1, roleStream},
		{"fscanf", 2, roleFormat},
	}

	for _, test := range tests {
		specs := apiArguments(test.api)

		found := false

		for _, spec := range specs {
			if spec.Position == test.position &&
				spec.Role == test.role {
				found = true
				break
			}
		}

		if !found {
			t.Fatalf(
				"incorrect argument semantics: %+v",
				test,
			)
		}
	}
}

func TestDuplicateArgumentPosition(t *testing.T) {
	args := []dataflow.Argument{
		{Position: 1, Location: "rdi"},
		{Position: 1, Location: "rsi"},
	}

	if _, ok := lookupArgument(args, 1); ok {
		t.Fatal("duplicate argument was trusted")
	}
}

func TestImportEvidenceIsolation(t *testing.T) {
	ctx := evidenceContext(nil)

	guide := Generate(
		ctx,
		Subject{
			Kind: KindAPIImport,
			API:  "strcpy",
		},
	)

	if !evidenceContains(
		guide.MissingEvidence,
		"Resolved executable call site",
	) {
		t.Fatal("missing unresolved-call evidence")
	}

	if evidenceContains(
		guide.Evidence,
		"Argument 1",
	) {
		t.Fatal("import received invented arguments")
	}
}

func TestUnknownProtectionEvidence(t *testing.T) {
	ctx := NewContext(
		binary.Info{},
		elf.ET_EXEC,
		nil,
		nil,
		dataflow.Result{},
		security.Result{},
	)

	guide := Generate(
		ctx,
		Subject{
			ID:   "SEC-EXECSTACK",
			Kind: KindHardening,
		},
	)

	if !evidenceContains(
		guide.Evidence,
		"NX: unknown",
	) {
		t.Fatal("unknown protection was misclassified")
	}
}
