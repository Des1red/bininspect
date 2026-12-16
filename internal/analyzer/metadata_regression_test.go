package analyzer

import (
	"debug/elf"
	"testing"

	"bininspect/internal/binary"
	"bininspect/internal/decoder"
)

func TestPreserveELFMetadata(t *testing.T) {
	parsed := &binary.ELFResult{
		Info: binary.Info{
			Format:       binary.FormatELF,
			Architecture: binary.ArchX8664,
			Bits:         64,
		},

		Header: elf.FileHeader{
			Type: elf.ET_EXEC,
		},

		Image: &binary.Image{},

		Sections: []elf.SectionHeader{
			{
				Name: ".debug_info",
				Size: 64,
			},
		},

		Dynamic: binary.ELFDynamicInfo{
			Present: true,
			Needed:  []string{"libc.so.6"},
		},

		Validation: binary.ELFCrossValidation{
			Mode:                "dual-source",
			ComparedSymbols:     6,
			ComparedRelocations: 5,
		},
	}

	got, err := AnalyzeELF(
		parsed,
		decoder.Result{},
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(got.DependencyNames) != 1 ||
		got.DependencyNames[0] != "libc.so.6" {

		t.Fatal("dependency information was lost")
	}

	if got.DebugInfo !=
		"embedded debug information observed" {

		t.Fatal("debug information was lost")
	}

	if !got.DynamicPresent {
		t.Fatal("dynamic metadata status was lost")
	}

	if got.Validation.Mode != "dual-source" ||
		got.Validation.ComparedSymbols != 6 ||
		got.Validation.ComparedRelocations != 5 {

		t.Fatal("validation metadata was lost")
	}
}
