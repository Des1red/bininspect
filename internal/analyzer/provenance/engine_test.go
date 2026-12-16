package provenance

import (
	"testing"

	"bininspect/internal/analyzer/dataflow"
)

func TestSourceClassification(t *testing.T) {
	tests := []struct {
		api   string
		want  Channel
		known bool
	}{
		{"gets", ChannelStdin, true},
		{"scanf", ChannelStdin, true},
		{"__isoc99_scanf", ChannelStdin, true},
		{"gets@GLIBC_2.0", ChannelStdin, true},

		{"fgets", ChannelStream, true},
		{"fread", ChannelStream, true},
		{"fscanf", ChannelStream, true},
		{"getline", ChannelStream, true},

		{"read", ChannelDescriptor, true},
		{"pread", ChannelDescriptor, true},

		{"recv", ChannelSocket, true},
		{"recvfrom", ChannelSocket, true},

		{"getenv", ChannelEnvironment, true},
		{"secure_getenv", ChannelEnvironment, true},

		{"sscanf", ChannelMemory, true},

		{"strcpy", ChannelUnknown, false},
		{"sprintf", ChannelUnknown, false},
		{"malloc", ChannelUnknown, false},
		{"unresolved", ChannelUnknown, false},
		{"", ChannelUnknown, false},
	}

	for _, test := range tests {
		t.Run(test.api, func(t *testing.T) {
			got, known := classifySource(test.api)

			if got != test.want ||
				known != test.known {

				t.Fatalf(
					"got %s/%t, want %s/%t",
					got,
					known,
					test.want,
					test.known,
				)
			}
		})
	}
}

func TestDiscoverSources(t *testing.T) {
	flow := dataflow.Result{
		Supported: true,

		Calls: []dataflow.CallTrace{
			{
				Section: 4,
				Address: 0x3000,
				Target:  "fgets",
			},
			{
				Section: 4,
				Address: 0x1000,
				Target:  "gets@GLIBC_2.0",
			},
			{
				Section: 4,
				Address: 0x2000,
				Target:  "strcpy",
			},
		},

		UntracedCalls: []dataflow.CallReference{
			{
				Section: 5,
				Address: 0x1000,
				Target:  "read",
			},
		},
	}

	got := Discover(flow)

	if len(got.Sources) != 3 {
		t.Fatalf(
			"got %d sources, want 3",
			len(got.Sources),
		)
	}

	if got.Sources[0].API != "gets" ||
		got.Sources[0].Channel != ChannelStdin {
		t.Fatal("incorrect first source")
	}

	if got.Sources[1].API != "fgets" ||
		got.Sources[1].Channel != ChannelStream {
		t.Fatal("incorrect stream source")
	}

	if got.Sources[2].API != "read" ||
		got.Sources[2].Channel != ChannelDescriptor {
		t.Fatal("incorrect descriptor source")
	}

	if got.Sources[2].Evidence != EvidenceDecoded {
		t.Fatal("incorrect decoded evidence type")
	}
}

func TestDiscoverDuplicateSource(t *testing.T) {
	flow := dataflow.Result{
		Calls: []dataflow.CallTrace{
			{
				Section: 4,
				Address: 0x1000,
				Target:  "gets",
			},
		},

		UntracedCalls: []dataflow.CallReference{
			{
				Section: 4,
				Address: 0x1000,
				Target:  "gets@GLIBC_2.0",
			},
		},
	}

	got := Discover(flow)

	if len(got.Sources) != 1 {
		t.Fatal("duplicate source retained")
	}

	if got.Sources[0].Evidence != EvidenceTrace {
		t.Fatal("modeled reference was lost")
	}
}

func TestDiscoverConflictingTargets(t *testing.T) {
	flow := dataflow.Result{
		Calls: []dataflow.CallTrace{
			{
				Section: 4,
				Address: 0x1000,
				Target:  "gets",
			},
			{
				Section: 4,
				Address: 0x1000,
				Target:  "fgets",
			},
		},
	}

	got := Discover(flow)

	if len(got.Sources) != 0 {
		t.Fatal("conflicting source was trusted")
	}
}

func TestDiscoverSectionIdentity(t *testing.T) {
	flow := dataflow.Result{
		Calls: []dataflow.CallTrace{
			{
				Section: 4,
				Address: 0x20,
				Target:  "gets",
			},
			{
				Section: 5,
				Address: 0x20,
				Target:  "getenv",
			},
		},
	}

	got := Discover(flow)

	if len(got.Sources) != 2 {
		t.Fatal("section-relative identity was lost")
	}
}

func TestDiscoverUnsupportedDataFlow(t *testing.T) {
	flow := dataflow.Result{
		Supported: false,

		UntracedCalls: []dataflow.CallReference{
			{
				Section: 1,
				Address: 0x1000,
				Target:  "scanf",
			},
		},
	}

	got := Discover(flow)

	if len(got.Sources) != 1 {
		t.Fatal("decoded source was not discovered")
	}

	if got.Sources[0].Evidence != EvidenceDecoded {
		t.Fatal("incorrect evidence classification")
	}
}

func TestDiscoverEmpty(t *testing.T) {
	got := Discover(dataflow.Result{})

	if len(got.Sources) != 0 {
		t.Fatal("unexpected input sources")
	}
}
