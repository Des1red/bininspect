package guidance

import (
	"debug/elf"
	"testing"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/provenance"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

func newInputContext(
	flow dataflow.Result,
) *Context {
	return NewContext(
		binary.Info{
			Architecture: binary.ArchX8664,
			Bits:         64,
		},
		elf.ET_EXEC,
		nil,
		nil,
		flow,
		security.Result{},
	)
}

func TestResolveInputChannels(t *testing.T) {
	tests := []struct {
		api    string
		target string
		want   provenance.Channel
	}{
		{
			"gets",
			"gets@GLIBC_2.0",
			provenance.ChannelStdin,
		},
		{
			"scanf",
			"__isoc99_scanf",
			provenance.ChannelStdin,
		},
		{
			"fscanf",
			"fscanf",
			provenance.ChannelStream,
		},
		{
			"sscanf",
			"sscanf",
			provenance.ChannelMemory,
		},
		{
			"read",
			"read",
			provenance.ChannelDescriptor,
		},
		{
			"recv",
			"recv",
			provenance.ChannelSocket,
		},
	}

	for _, test := range tests {
		t.Run(test.api, func(t *testing.T) {
			ctx := newInputContext(
				dataflow.Result{
					Supported: true,

					Calls: []dataflow.CallTrace{
						{
							Section: 4,
							Address: 0x1000,
							Target:  test.target,
						},
					},
				},
			)

			got := resolveInput(
				ctx,
				Subject{
					Kind: KindAPICall,
					API:  test.api,

					Location: Location{
						Section: 4,
						Address: 0x1000,
					},

					HasLocation: true,
				},
			)

			if got == nil {
				t.Fatal("missing input evidence")
			}

			if got.Status != InputSourceReference {
				t.Fatalf(
					"unexpected status: %s",
					got.Status,
				)
			}

			if got.Channel != test.want {
				t.Fatalf(
					"channel=%s, want=%s",
					got.Channel,
					test.want,
				)
			}
		})
	}
}

func TestUnrelatedSourceNotAttributed(t *testing.T) {
	ctx := newInputContext(
		dataflow.Result{
			Calls: []dataflow.CallTrace{
				{
					Section: 4,
					Address: 0x1000,
					Target:  "gets",
				},
				{
					Section: 4,
					Address: 0x2000,
					Target:  "strcpy",
				},
			},
		},
	)

	got := resolveInput(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "strcpy",

			Location: Location{
				Section: 4,
				Address: 0x2000,
			},

			HasLocation: true,
		},
	)

	if got.Status != InputUnresolved {
		t.Fatal("unrelated source was attributed")
	}

	if got.Channel != provenance.ChannelUnknown {
		t.Fatal("input channel was incorrectly inferred")
	}
}

func TestInputSectionIdentity(t *testing.T) {
	ctx := newInputContext(
		dataflow.Result{
			Calls: []dataflow.CallTrace{
				{
					Section: 4,
					Address: 0x20,
					Target:  "gets",
				},
			},
		},
	)

	got := resolveInput(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",

			Location: Location{
				Section: 5,
				Address: 0x20,
			},

			HasLocation: true,
		},
	)

	if got.Status != InputUnresolved {
		t.Fatal("different ELF sections were merged")
	}
}

func TestInputTargetDisagreement(t *testing.T) {
	ctx := newInputContext(
		dataflow.Result{
			Calls: []dataflow.CallTrace{
				{
					Section: 4,
					Address: 0x1000,
					Target:  "fgets",
				},
			},
		},
	)

	got := resolveInput(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",

			Location: Location{
				Section: 4,
				Address: 0x1000,
			},

			HasLocation: true,
		},
	)

	if got.Status != InputUnresolved {
		t.Fatal("disagreeing target was trusted")
	}
}

func TestInputDecodedReference(t *testing.T) {
	ctx := newInputContext(
		dataflow.Result{
			Supported: false,

			UntracedCalls: []dataflow.CallReference{
				{
					Section: 3,
					Address: 0x2000,
					Target:  "scanf",
				},
			},
		},
	)

	got := resolveInput(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "scanf",

			Location: Location{
				Section: 3,
				Address: 0x2000,
			},

			HasLocation: true,
		},
	)

	if got.Status != InputSourceReference {
		t.Fatal("decoded input reference was lost")
	}

	if got.Source != provenance.EvidenceDecoded {
		t.Fatal("incorrect evidence classification")
	}
}

func TestInputNonAPIFindings(t *testing.T) {
	for _, kind := range []Kind{
		KindAPIImport,
		KindHardening,
		KindUnknown,
	} {
		got := resolveInput(
			nil,
			Subject{Kind: kind},
		)

		if got != nil {
			t.Fatalf(
				"unexpected input evidence for %s",
				kind,
			)
		}
	}
}

func TestInputNilContext(t *testing.T) {
	got := resolveInput(
		nil,
		Subject{
			Kind: KindAPICall,
			API:  "gets",
		},
	)

	if got == nil ||
		got.Status != InputUnresolved {
		t.Fatal("invalid nil-context handling")
	}
}

func TestInputGuidanceIntegration(t *testing.T) {
	ctx := newInputContext(
		dataflow.Result{
			Supported: true,

			Calls: []dataflow.CallTrace{
				{
					Section: 4,
					Address: 0x1000,
					Target:  "gets",
				},
			},
		},
	)

	guide := Generate(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",

			Location: Location{
				Section: 4,
				Address: 0x1000,
			},

			HasLocation: true,
		},
	)

	if guide.Input == nil {
		t.Fatal("guidance has no input evidence")
	}

	if guide.Input.Channel != provenance.ChannelStdin {
		t.Fatal("incorrect input channel")
	}
}
