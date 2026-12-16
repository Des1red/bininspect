package dataflow

import (
	"strings"

	"bininspect/internal/binary"
	"bininspect/internal/decoder"
)

// isStackMemory identifies explicit memory operands whose
// base register contains a modeled stack reference.
func isStackMemory(
	st state,
	op decoder.Operand,
	arch binary.Architecture,
) bool {
	if op.Kind != decoder.OperandMemory {
		return false
	}

	// Indexed addressing requires additional modeling.
	if op.Memory.Index != "" {
		return false
	}

	if op.Memory.Base == "" {
		return false
	}

	// Do not interpret unrelated segment-relative
	// references as ordinary stack memory.
	segment := strings.ToUpper(op.Memory.Segment)

	if segment != "" && segment != "SS" {
		return false
	}

	if !isFullRegister(op.Memory.Base, arch) {
		return false
	}

	base := canonicalRegister(op.Memory.Base)

	value, found := st.regs[base]

	return found &&
		value.Kind == "stack-address"
}

// observeStackAccess records supported explicit memory
// operations using the state before instruction execution.
func observeStackAccess(
	st state,
	inst decoder.Instruction,
	arch binary.Architecture,
	summary *StackAccessSummary,
) {
	if summary == nil ||
		inst.Flow != decoder.FlowNone {
		return
	}

	if inst.AddressBits != 0 {
		switch arch {
		case binary.ArchX86:
			if inst.AddressBits != 32 {
				return
			}

		case binary.ArchX8664:
			if inst.AddressBits != 64 {
				return
			}

		default:
			return
		}
	}

	args := inst.Operands

	isMemory := func(position int) bool {
		return position >= 0 &&
			position < len(args) &&
			isStackMemory(
				st,
				args[position],
				arch,
			)
	}

	read := false
	write := false
	compare := false

	switch strings.ToUpper(inst.Mnemonic) {
	case "LEA":
		// LEA computes an address without accessing
		// the referenced memory.
		if len(args) == 2 && isMemory(1) {
			summary.AddressExpressions++
		}

		return

	case "MOV", "MOVABS":
		if len(args) == 2 {
			write = isMemory(0)
			read = isMemory(1)
		}

	case "MOVZX", "MOVSX", "MOVSXD":
		if len(args) == 2 {
			read = isMemory(1)
		}

	case "CMP", "TEST":
		for i := range args {
			if isMemory(i) {
				read = true
				compare = true
			}
		}

	case "ADD", "SUB", "AND", "OR", "XOR":
		if len(args) == 2 {
			// A memory destination is read and written.
			write = isMemory(0)
			read = write || isMemory(1)
		}

	case "INC", "DEC", "NEG", "NOT":
		if len(args) == 1 {
			write = isMemory(0)
			read = write
		}

	case "PUSH":
		// Count an explicit memory source, not the
		// instruction's implicit stack write.
		read = isMemory(0)

	case "POP":
		// Count an explicit memory destination, not
		// the instruction's implicit stack read.
		write = isMemory(0)

	default:
		// Unsupported instruction semantics must not
		// produce invented memory-access evidence.
		return
	}

	if read {
		summary.ReadInstructions++
	}

	if write {
		summary.WriteInstructions++
	}

	if compare {
		summary.CompareInstructions++
	}
}
