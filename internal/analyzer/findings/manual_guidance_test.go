package findings

import (
	"debug/elf"
	"reflect"
	"testing"

	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/guidance"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

func TestAddManualGuidance(t *testing.T) {
	items := []Finding{
		{
			ID:         "API-gets-4-1000",
			Kind:       guidance.KindAPICall,
			API:        "gets",
			Severity:   "high",
			Confidence: "high",
			Section:    4,
			Address:    0x1000,
			HasAddress: true,
			Evidence:   []string{"Named call"},
		},
		{
			ID:   "API-strcpy-4-2000",
			Kind: guidance.KindAPICall,
			API:  "strcpy",
		},
		{
			ID:   "IMPORT-scanf",
			Kind: guidance.KindAPIImport,
			API:  "scanf",
		},
		{
			ID:   "SEC-NONPIE",
			Kind: guidance.KindHardening,
		},
		{
			ID: "FUTURE-FINDING",
		},
	}

	ctx := guidance.NewContext(
		binary.Info{
			Architecture: binary.ArchX8664,
		},
		elf.ET_EXEC,
		nil,
		nil,
		dataflow.Result{},
		security.Result{},
	)

	got := AddManualGuidance(items, ctx)

	if len(got) != len(items) {
		t.Fatal("finding count changed")
	}

	for i := range got {
		if got[i].ManualGuidance == nil {
			t.Fatalf(
				"missing guidance for %s",
				got[i].ID,
			)
		}

		if items[i].ManualGuidance != nil {
			t.Fatal("original finding was modified")
		}

		copy := got[i]
		copy.ManualGuidance = nil

		if !reflect.DeepEqual(copy, items[i]) {
			t.Fatalf(
				"original finding metadata changed: %s",
				items[i].ID,
			)
		}
	}
}

func TestAddManualGuidanceEmpty(t *testing.T) {
	got := AddManualGuidance(nil, nil)

	if len(got) != 0 {
		t.Fatal("unexpected generated findings")
	}
}
