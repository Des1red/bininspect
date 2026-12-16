package dataflow

import (
	"testing"

	"bininspect/internal/binary"
	"bininspect/internal/decoder"
)

func TestStackMemoryObservations(t *testing.T) {
	tests := []struct {
		name string
		arch binary.Architecture
		sp   string
		reg  string
		word uint8
	}{
		{
			name: "x86",
			arch: binary.ArchX86,
			sp:   "ESP",
			reg:  "EAX",
			word: 4,
		},
		{
			name: "x86-64",
			arch: binary.ArchX8664,
			sp:   "RSP",
			reg:  "RAX",
			word: 8,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			insts := []decoder.Instruction{
				instruction(
					0x1000, 4,
					"SUB", decoder.FlowNone,
					reg(test.sp),
					imm(32),
				),

				instruction(
					0x1004, 4,
					"MOV", decoder.FlowNone,
					mem(test.sp, 8, test.word),
					imm(1),
				),

				instruction(
					0x1008, 4,
					"LEA", decoder.FlowNone,
					reg(test.reg),
					mem(test.sp, 8, test.word),
				),

				instruction(
					0x100c, 4,
					"MOV", decoder.FlowNone,
					reg(test.reg),
					mem(test.sp, 8, test.word),
				),

				instruction(
					0x1010, 4,
					"CMP", decoder.FlowNone,
					mem(test.sp, 8, test.word),
					imm(1),
				),

				instruction(
					0x1014, 1,
					"RET", decoder.FlowReturn,
				),
			}

			got := run(
				t,
				test.arch,
				insts,
			)

			if len(got.Stack) != 1 {
				t.Fatal("missing stack observation")
			}

			want := StackAccessSummary{
				AddressExpressions:  1,
				ReadInstructions:    2,
				WriteInstructions:   1,
				CompareInstructions: 1,
			}

			if got.Stack[0].Accesses != want {
				t.Fatalf(
					"accesses=%+v, want=%+v",
					got.Stack[0].Accesses,
					want,
				)
			}
		})
	}
}

func TestStackMemoryUnknownBase(t *testing.T) {
	st := newState()

	inst := instruction(
		0x1000, 4,
		"MOV", decoder.FlowNone,
		reg("RAX"),
		mem("RBX", 8, 8),
	)

	var got StackAccessSummary

	observeStackAccess(
		st,
		inst,
		binary.ArchX8664,
		&got,
	)

	if got != (StackAccessSummary{}) {
		t.Fatal("unknown memory base classified as stack")
	}
}

func TestStackMemoryIndexedOperand(t *testing.T) {
	st := newState()

	operand := mem("RSP", 8, 8)
	operand.Memory.Index = "RCX"

	inst := instruction(
		0x1000, 4,
		"MOV", decoder.FlowNone,
		reg("RAX"),
		operand,
	)

	var got StackAccessSummary

	observeStackAccess(
		st,
		inst,
		binary.ArchX8664,
		&got,
	)

	if got != (StackAccessSummary{}) {
		t.Fatal("unresolved indexed reference was trusted")
	}
}

func TestStackMemoryReadModifyWrite(t *testing.T) {
	st := newState()

	inst := instruction(
		0x1000, 4,
		"ADD", decoder.FlowNone,
		mem("RSP", 8, 8),
		imm(1),
	)

	var got StackAccessSummary

	observeStackAccess(
		st,
		inst,
		binary.ArchX8664,
		&got,
	)

	if got.ReadInstructions != 1 ||
		got.WriteInstructions != 1 {

		t.Fatalf(
			"incorrect read-modify-write observation: %+v",
			got,
		)
	}
}

func TestStackMemoryLEADoesNotRead(t *testing.T) {
	st := newState()

	inst := instruction(
		0x1000, 4,
		"LEA", decoder.FlowNone,
		reg("RAX"),
		mem("RSP", 8, 8),
	)

	var got StackAccessSummary

	observeStackAccess(
		st,
		inst,
		binary.ArchX8664,
		&got,
	)

	if got.AddressExpressions != 1 ||
		got.ReadInstructions != 0 ||
		got.WriteInstructions != 0 {

		t.Fatalf(
			"LEA incorrectly classified: %+v",
			got,
		)
	}
}
