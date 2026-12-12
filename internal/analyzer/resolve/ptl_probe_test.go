package resolve_test

import (
	"debug/elf"
	"os"
	"sort"
	"testing"

	"bininspect/internal/analyzer/cfg"
	"bininspect/internal/analyzer/functions"
	"bininspect/internal/analyzer/resolve"
	"bininspect/internal/binary"
	"bininspect/internal/decoder"
	"bininspect/internal/testutil"
)

func TestProbeHostPLT(t *testing.T) {
	target := testutil.ProbeELF(t)

	f, err := os.Open(target)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := binary.Engine(f, uint64(info.Size()))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Info.Architecture != binary.ArchX8664 {
		t.Skip("probe requires x86-64 ELF")
	}
	decoded, err := decoder.Engine(parsed)
	if err != nil {
		t.Fatal(err)
	}

	graphs, err := cfg.BuildWithLeaders(
		decoded,
		functions.Leaders(parsed, decoded),
	)
	if err != nil {
		t.Fatal(err)
	}

	slots, named := 0, 0

	for _, rel := range parsed.DynamicMetadata.Relocations {
		if rel.Type == uint32(elf.R_X86_64_JMP_SLOT) {
			slots++
			if rel.SymbolName != "" {
				named++
			}
		}
	}

	targets := resolve.PLTTargets(parsed, graphs)

	t.Logf(
		"JUMP_SLOT relocations=%d, named=%d, resolved PLT entries=%d",
		slots,
		named,
		len(targets),
	)

	addresses := make(
		[]uint64,
		0,
		len(targets),
	)

	for address := range targets {
		addresses = append(
			addresses,
			address,
		)
	}

	sort.Slice(addresses, func(i, j int) bool {
		return addresses[i] < addresses[j]
	})

	for i, address := range addresses {
		if i >= 10 {
			break
		}

		t.Logf(
			"PLT target %#x: %q",
			address,
			targets[address],
		)
	}

	printed := 0

	for _, graph := range graphs {
		if graph.Name != ".plt" &&
			graph.Name != ".plt.sec" {
			continue
		}

		for _, block := range graph.Blocks {
			for _, inst := range block.Instructions {
				if inst.Flow != decoder.FlowJump ||
					!inst.Indirect {
					continue
				}

				if printed >= 6 {
					return
				}

				t.Logf(
					"%s block=%#x jump=%#x operands=%+v",
					graph.Name,
					block.Start,
					inst.Address,
					inst.Operands,
				)

				printed++
			}
		}
	}
}
