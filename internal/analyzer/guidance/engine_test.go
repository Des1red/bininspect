package guidance

import (
	"debug/elf"
	"strings"
	"testing"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

func TestGenerateCategories(t *testing.T) {
	tests := []struct {
		name string
		kind Kind
		api  string
	}{
		{"gets", KindAPICall, "gets"},
		{"strcpy", KindAPICall, "strcpy"},
		{"strcat", KindAPICall, "strcat"},
		{"sprintf", KindAPICall, "sprintf"},
		{"vsprintf", KindAPICall, "vsprintf"},
		{"scanf", KindAPICall, "scanf"},
		{"sscanf", KindAPICall, "sscanf"},
		{"fscanf", KindAPICall, "fscanf"},
		{"import", KindAPIImport, "strcpy"},
		{"hardening", KindHardening, ""},
		{"unknown", KindUnknown, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			guide := Generate(
				nil,
				Subject{
					Kind:  test.kind,
					API:   test.api,
					Title: test.name,
				},
			)

			if guide == nil {
				t.Fatal("missing guidance")
			}

			if guide.Status == "" ||
				guide.Hypothesis == "" ||
				guide.Expected == "" ||
				guide.Limitations == "" ||
				len(guide.Steps) == 0 {
				t.Fatalf(
					"incomplete guidance: %+v",
					guide,
				)
			}

			if test.api != "" &&
				!strings.Contains(
					strings.Join(guide.Steps, "\n"),
					test.api,
				) {
				t.Fatal("missing API reference")
			}

			if guide.HasCandidateDistance {
				t.Fatal("unexpected candidate distance")
			}
		})
	}
}

func TestGenerateCallTraceStatus(t *testing.T) {
	tests := []struct {
		name      string
		supported bool
		count     int
		expected  string
	}{
		{
			"unsupported",
			false,
			0,
			"Data-flow analysis is unavailable",
		},
		{
			"missing",
			true,
			0,
			"No attributable data-flow trace",
		},
		{
			"unique",
			true,
			1,
			"A unique modeled call trace",
		},
		{
			"ambiguous",
			true,
			2,
			"Multiple call traces (2)",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			flow := dataflow.Result{
				Supported: test.supported,
			}

			for i := 0; i < test.count; i++ {
				flow.Calls = append(
					flow.Calls,
					dataflow.CallTrace{
						Section: 4,
						Address: 0x1000,
						Target:  "strcpy",
					},
				)
			}

			ctx := NewContext(
				binary.Info{
					Architecture: binary.ArchX8664,
				},
				elf.ET_EXEC,
				nil,
				nil,
				flow,
				security.Result{},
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

			steps := strings.Join(guide.Steps, "\n")

			if !strings.Contains(
				steps,
				test.expected,
			) {
				t.Fatalf(
					"unexpected guidance: %s",
					steps,
				)
			}
		})
	}
}

func TestGenerateRelocatableLocation(t *testing.T) {
	ctx := NewContext(
		binary.Info{},
		elf.ET_REL,
		nil,
		nil,
		dataflow.Result{},
		security.Result{},
	)

	guide := Generate(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",

			Location: Location{
				Section: 7,
				Address: 0x40,
			},

			HasLocation: true,
		},
	)

	steps := strings.Join(guide.Steps, "\n")

	if !strings.Contains(
		steps,
		"section 7, section-relative offset 0x40",
	) {
		t.Fatalf(
			"missing section-relative location: %s",
			steps,
		)
	}
}

func TestGenerateRecommendation(t *testing.T) {
	guide := Generate(
		nil,
		Subject{
			Kind:           KindHardening,
			Recommendation: "Enable full RELRO.",
		},
	)

	if !strings.Contains(
		strings.Join(guide.Steps, "\n"),
		"Enable full RELRO.",
	) {
		t.Fatal("missing remediation guidance")
	}
}
