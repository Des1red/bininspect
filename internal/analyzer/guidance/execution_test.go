package guidance

import (
	"debug/elf"
	"testing"

	"bininspect/internal/analyzer/provenance"
)

func TestExecutionSelection(t *testing.T) {
	tests := []struct {
		name    string
		kind    Kind
		api     string
		elfType elf.Type
		input   *InputEvidence
		want    string
	}{
		{
			name:    "stdin",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_EXEC,
			input: &InputEvidence{
				Status:  InputSourceReference,
				API:     "gets",
				Channel: provenance.ChannelStdin,
			},
			want: "printf / Python 3",
		},
		{
			name:    "unresolved stdin",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_EXEC,
			want:    "GDB / LLDB",
		},
		{
			name:    "string copy",
			kind:    KindAPICall,
			api:     "strcpy",
			elfType: elf.ET_EXEC,
			want:    "GDB / LLDB",
		},
		{
			name:    "formatted input",
			kind:    KindAPICall,
			api:     "scanf",
			elfType: elf.ET_EXEC,
			want:    "GDB / LLDB",
		},
		{
			name:    "formatted output",
			kind:    KindAPICall,
			api:     "sprintf",
			elfType: elf.ET_EXEC,
			want:    "GDB / LLDB",
		},
		{
			name:    "relocatable object",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_REL,
			want:    "readelf",
		},
		{
			name:    "shared library",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_DYN,
			want:    "readelf",
		},
		{
			name: "unconfirmed import",
			kind: KindAPIImport,
			api:  "gets",
			want: "readelf",
		},
		{
			name: "hardening",
			kind: KindHardening,
			want: "readelf",
		},
		{
			name: "unknown",
			kind: KindUnknown,
			want: "Manual review",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := &Context{
				ELFType: test.elfType,
			}

			got := selectExecution(
				ctx,
				Subject{
					Kind: test.kind,
					API:  test.api,

					HasLocation: test.kind == KindAPICall,
				},
				test.input,
			)

			if got == nil {
				t.Fatal("missing recommendation")
			}

			if got.Tool != test.want {
				t.Fatalf(
					"tool=%q, want=%q",
					got.Tool,
					test.want,
				)
			}

			if got.Reason == "" {
				t.Fatal("missing recommendation reason")
			}
		})
	}
}
