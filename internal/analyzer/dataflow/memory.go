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

// stackLoadRegister identifies a register receiving
// a value from a modeled stack-memory reference.
func stackLoadRegister(
	st state,
	inst decoder.Instruction,
	arch binary.Architecture,
) string {
	if inst.Flow != decoder.FlowNone ||
		!strings.EqualFold(inst.Mnemonic, "MOV") ||
		len(inst.Operands) != 2 {

		return ""
	}

	if inst.AddressBits != 0 {
		switch arch {
		case binary.ArchX86:
			if inst.AddressBits != 32 {
				return ""
			}

		case binary.ArchX8664:
			if inst.AddressBits != 64 {
				return ""
			}

		default:
			return ""
		}
	}

	dst := inst.Operands[0]
	src := inst.Operands[1]

	if dst.Kind != decoder.OperandRegister ||
		!isStackMemory(st, src, arch) ||
		src.Memory.SizeBytes == 0 {

		return ""
	}

	return strings.ToUpper(dst.Register)
}

// comparesLoadedRegister recognizes a comparison
// using the exact register loaded by the preceding
// instruction.
func comparesLoadedRegister(
	inst decoder.Instruction,
	register string,
) bool {
	if register == "" ||
		inst.Flow != decoder.FlowNone ||
		len(inst.Operands) != 2 {

		return false
	}

	switch strings.ToUpper(inst.Mnemonic) {
	case "CMP", "TEST":
	default:
		return false
	}

	for _, operand := range inst.Operands {
		if operand.Kind == decoder.OperandRegister &&
			strings.EqualFold(
				operand.Register,
				register,
			) {

			return true
		}
	}

	return false
}

func observeStackOperand(
	st state,
	inst decoder.Instruction,
	arch binary.Architecture,
) (StackOperand, bool) {
	var result StackOperand

	if inst.Flow != decoder.FlowNone ||
		len(inst.Operands) != 2 {
		return result, false
	}

	switch arch {
	case binary.ArchX86:
		if inst.AddressBits != 0 &&
			inst.AddressBits != 32 {
			return result, false
		}

	case binary.ArchX8664:
		if inst.AddressBits != 0 &&
			inst.AddressBits != 64 {
			return result, false
		}

	default:
		return result, false
	}

	mnemonic := strings.ToUpper(inst.Mnemonic)

	switch mnemonic {
	case "MOV", "MOVABS",
		"MOVZX", "MOVSX", "MOVSXD",
		"LEA", "CMP", "TEST":
	default:
		return result, false
	}

	for i, operand := range inst.Operands {
		if !isStackMemory(st, operand, arch) {
			continue
		}

		offset, ok := st.stackAddress(operand)
		if !ok {
			continue
		}

		base := st.regs[canonicalRegister(operand.Memory.Base)]

		result = StackOperand{
			Address:   inst.Address,
			Mnemonic:  mnemonic,
			Position:  i + 1,
			SizeBytes: operand.Memory.SizeBytes,

			Location: Value{
				Kind:        "stack-address",
				Origin:      base.Origin,
				StackOffset: offset,
			},
		}

		other := inst.Operands[1-i]

		if other.Kind == decoder.OperandImmediate {
			result.HasImmediate = true
			result.Immediate = other.Immediate
		}

		return result, true
	}

	return result, false
}

func followingComparisonBranch(
	instructions []decoder.Instruction,
	index int,
) (uint64, string) {
	if index < 0 ||
		index >= len(instructions)-1 {
		return 0, ""
	}

	current := instructions[index]
	next := instructions[index+1]

	switch strings.ToUpper(current.Mnemonic) {
	case "CMP", "TEST":
	default:
		return 0, ""
	}

	if current.Size == 0 ||
		next.Address < current.Address ||
		next.Address-current.Address !=
			uint64(current.Size) {

		return 0, ""
	}

	if next.Flow != decoder.FlowConditional {
		return 0, ""
	}

	mnemonic := strings.ToUpper(next.Mnemonic)

	// These conditional jumps consume processor flags.
	// Register-counter branches are deliberately excluded.
	switch mnemonic {
	case "JA", "JAE", "JB", "JBE",
		"JC", "JNC",
		"JE", "JNE", "JZ", "JNZ",
		"JG", "JGE", "JL", "JLE",
		"JO", "JNO", "JS", "JNS",
		"JP", "JNP", "JPE", "JPO",
		"JNA", "JNAE", "JNB", "JNBE",
		"JNG", "JNGE", "JNL", "JNLE":

		return next.Address, mnemonic
	}

	return 0, ""
}

func describeRegisterComparison(
	inst decoder.Instruction,
	source StackOperand,
	register string,
) StackRegisterComparison {
	result := StackRegisterComparison{
		Function:       source.Function,
		Section:        source.Section,
		FunctionEntry:  source.FunctionEntry,
		LoadAddress:    source.Address,
		CompareAddress: inst.Address,
		Register:       register,
		Source:         source,
		Mnemonic:       strings.ToUpper(inst.Mnemonic),
	}

	for _, operand := range inst.Operands {
		if operand.Kind == decoder.OperandImmediate {
			result.HasImmediate = true
			result.Immediate = operand.Immediate
		}
	}

	if result.Mnemonic == "TEST" &&
		len(inst.Operands) == 2 {

		left := inst.Operands[0]
		right := inst.Operands[1]

		result.SelfTest =
			left.Kind == decoder.OperandRegister &&
				right.Kind == decoder.OperandRegister &&
				strings.EqualFold(left.Register, register) &&
				strings.EqualFold(right.Register, register)
	}

	return result
}
