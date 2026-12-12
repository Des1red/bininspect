package guidance

import (
	"debug/elf"
	"testing"

	"bininspect/internal/analyzer/security"
)

func TestExecutionSelection(t *testing.T) {
	tests := []struct {
		name    string
		kind    Kind
		api     string
		elfType elf.Type
		pie     string
		want    ExecutionKind
	}{
		{
			"gets",
			KindAPICall,
			"gets",
			elf.ET_EXEC,
			"",
			ExecutionStdin,
		},
		{
			"scanf",
			KindAPICall,
			"scanf",
			elf.ET_DYN,
			"enabled",
			ExecutionStdin,
		},
		{
			"strcpy",
			KindAPICall,
			"strcpy",
			elf.ET_EXEC,
			"",
			ExecutionDebugger,
		},
		{
			"fscanf",
			KindAPICall,
			"fscanf",
			elf.ET_EXEC,
			"",
			ExecutionDebugger,
		},
		{
			"object",
			KindAPICall,
			"gets",
			elf.ET_REL,
			"",
			ExecutionObject,
		},
		{
			"library",
			KindAPICall,
			"gets",
			elf.ET_DYN,
			"not-applicable",
			ExecutionUnavailable,
		},
		{
			"import",
			KindAPIImport,
			"gets",
			elf.ET_EXEC,
			"",
			ExecutionUnavailable,
		},
		{
			"hardening",
			KindHardening,
			"",
			elf.ET_EXEC,
			"",
			ExecutionELF,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := &Context{
				ELFType: test.elfType,

				Security: security.Result{
					PIE: security.Check{
						Status: test.pie,
					},
				},
			}

			got := Generate(
				ctx,
				Subject{
					Kind:        test.kind,
					API:         test.api,
					HasLocation: test.kind == KindAPICall,
				},
			)

			if got.Execution == nil {
				t.Fatal("missing execution method")
			}

			if got.Execution.Kind != test.want {
				t.Fatalf(
					"method=%s, want=%s",
					got.Execution.Kind,
					test.want,
				)
			}
		})
	}
}
