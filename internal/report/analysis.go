package report

import (
	"fmt"
	"sort"
	"strings"

	"bininspect/internal/analyzer"
)

func Recovery(r analyzer.Result) {
	rows := []string{
		fmt.Sprintf(
			"Recovered function candidates: %d",
			len(r.Functions),
		),
		"Function boundaries are heuristic; shared blocks and unreachable code may be unresolved.",
	}
	rows = append(rows, "")
	rows = append(rows, callStatisticsRows(r)...)
	rows = append(rows, "", "Recovered functions:")

	for i, fn := range r.Functions {
		if !fullReport && i >= 12 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional functions in saved report",
				len(r.Functions)-i,
			))
			break
		}

		rows = append(rows, fmt.Sprintf(
			"  %s at section %d, %#x (%s): %d blocks, %d instructions, %d calls",
			fn.Name,
			fn.Section,
			fn.Entry,
			fn.Source,
			len(fn.Blocks),
			fn.Instructions,
			len(fn.Calls),
		))
	}

	box("05  FUNCTION RECOVERY", rows...)
}

func DataFlow(r analyzer.Result) {
	if !r.DataFlow.Supported {

		box(
			"06  DATA-FLOW ANALYSIS",
			"Not supported for this architecture; typed decoding and CFG construction remain available.",
		)
		return
	}

	total := len(r.DataFlow.Calls) +
		len(r.DataFlow.UntracedCalls)

	rows := []string{
		fmt.Sprintf(
			"Decoded call sites accounted for: %d",
			total,
		),
		fmt.Sprintf(
			"Calls with recovered-function data-flow traces: %d",
			len(r.DataFlow.Calls),
		),
		fmt.Sprintf(
			"Calls outside recovered-function data flow: %d",
			len(r.DataFlow.UntracedCalls),
		),
		fmt.Sprintf(
			"Modeled stack-depth observations: %d",
			len(r.DataFlow.Stack),
		),
		"Untraced call references have no inferred argument values.",
		"Values are abstract facts, not proven runtime values or buffer bounds.",
	}
	for i, s := range r.DataFlow.Stack {
		if !fullReport && i >= 8 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional stack observations in saved report",
				len(r.DataFlow.Stack)-i,
			))
			break
		}

		status := "partial: no"
		if s.Partial {
			status = "partial: yes"
		}

		rows = append(rows, fmt.Sprintf(
			"  %s (section %d, %#x): modeled depth %d bytes (%s)",
			s.Function,
			s.Section,
			s.Entry,
			s.MaxDepthBytes,
			status,
		))
		accesses := s.Accesses

		if accesses.AddressExpressions != 0 ||
			accesses.ReadInstructions != 0 ||
			accesses.WriteInstructions != 0 ||
			accesses.CompareInstructions != 0 {

			rows = append(
				rows,

				fmt.Sprintf(
					"    Stack observations: addresses=%d reads=%d writes=%d comparisons=%d",
					accesses.AddressExpressions,
					accesses.ReadInstructions,
					accesses.WriteInstructions,
					accesses.CompareInstructions,
				),
			)
		}
	}

	if len(r.DataFlow.Calls) > 0 {
		rows = append(
			rows, "", "Call-site arguments with known values:",
		)
	}

	for i, call := range r.DataFlow.Calls {
		if !fullReport && i >= 12 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional calls in saved report",
				len(r.DataFlow.Calls)-i,
			))
			break
		}

		rows = append(rows, fmt.Sprintf(
			"  %s: %#x -> %s",
			call.Function,
			call.Address,
			call.Target,
		))

		known := 0

		for _, arg := range call.Arguments {
			if arg.Value.Kind == "" {
				continue
			}

			known++

			if !fullReport && known > 3 {
				rows = append(
					rows,
					"    ... more arguments in saved report",
				)
				break
			}

			rows = append(rows, fmt.Sprintf(
				"    arg %d (%s): %s",
				arg.Position,
				arg.Location,
				arg.Value.String(),
			))
		}
	}

	if len(r.DataFlow.UntracedCalls) > 0 {
		rows = append(
			rows,
			"",
			"Unattributed call references:",
		)

		for i, call := range r.DataFlow.UntracedCalls {
			if !fullReport && i >= 8 {
				rows = append(rows, fmt.Sprintf(
					"... %d additional references in saved report",
					len(r.DataFlow.UntracedCalls)-i,
				))
				break
			}

			rows = append(rows, fmt.Sprintf(
				"  section %d, %#x -> %s (indirect=%t)",
				call.Section,
				call.Address,
				call.Target,
				call.Indirect,
			))
		}
	}
	if len(r.DataFlow.StackRegisterComparisons) > 0 {
		rows = append(
			rows,
			"",
			"Register-mediated stack comparisons:",
		)

		for i, comparison := range r.DataFlow.StackRegisterComparisons {

			if !fullReport && i >= 12 {
				rows = append(rows, fmt.Sprintf(
					"... %d additional comparisons in saved report",
					len(r.DataFlow.StackRegisterComparisons)-i,
				))
				break
			}

			rows = append(rows, fmt.Sprintf(
				"%q (section %d): load %#x, compare %#x, register %s",
				comparison.Function,
				comparison.Section,
				comparison.LoadAddress,
				comparison.CompareAddress,
				comparison.Register,
			))
		}
	}
	rows = append(rows, stackEvidenceRows(r)...)
	box("06  DATA-FLOW ANALYSIS", rows...)
}

func callStatisticsRows(r analyzer.Result) []string {
	counts := make(map[string]int)

	total := 0
	unresolved := 0

	observe := func(target string) {
		total++

		if target == "" || target == "unresolved" {
			unresolved++
			return
		}

		// Numeric targets establish an address,
		// not necessarily a recovered function name.
		if strings.HasPrefix(target, "0x") {
			return
		}

		counts[target]++
	}

	for _, call := range r.DataFlow.Calls {
		observe(call.Target)
	}

	for _, call := range r.DataFlow.UntracedCalls {
		observe(call.Target)
	}

	type reference struct {
		Name  string
		Count int
	}

	refs := make([]reference, 0, len(counts))

	for name, count := range counts {
		refs = append(refs, reference{
			Name:  name,
			Count: count,
		})
	}

	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Count != refs[j].Count {
			return refs[i].Count > refs[j].Count
		}

		return refs[i].Name < refs[j].Name
	})

	rows := []string{
		fmt.Sprintf("Call sites accounted for: %d", total),
		fmt.Sprintf("Unique named callees: %d", len(counts)),
		fmt.Sprintf("Unresolved calls: %d", unresolved),
	}

	if len(refs) > 0 {
		rows = append(
			rows,
			"",
			"Most referenced functions:",
		)
	}

	for i, ref := range refs {
		if !fullReport && i >= 10 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional callees in saved report",
				len(refs)-i,
			))
			break
		}

		rows = append(rows, fmt.Sprintf(
			"%q: %d calls",
			ref.Name,
			ref.Count,
		))
	}

	return rows
}

func stackEvidenceRows(r analyzer.Result) []string {
	var rows []string

	if len(r.DataFlow.StackOperands) > 0 {
		rows = append(
			rows,
			"",
			"Modeled stack operands:",
		)
	}

	for i, operand := range r.DataFlow.StackOperands {
		if !fullReport && i >= 16 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional stack operands in saved report",
				len(r.DataFlow.StackOperands)-i,
			))

			break
		}

		line := fmt.Sprintf(
			"%q (section %d): %#x %s operand %d: %s",
			operand.Function,
			operand.Section,
			operand.Address,
			operand.Mnemonic,
			operand.Position,
			operand.Location.String(),
		)

		if operand.Mnemonic == "LEA" {
			line += " (address expression)"
		} else if operand.SizeBytes > 0 {
			line += fmt.Sprintf(
				", width=%d bytes",
				operand.SizeBytes,
			)
		}

		if operand.HasImmediate {
			line += fmt.Sprintf(
				", immediate operand=%#x",
				operand.Immediate,
			)
		}

		rows = append(rows, line)

		if operand.BranchMnemonic != "" {
			rows = append(rows, fmt.Sprintf(
				"Following conditional branch: %s at %#x",
				operand.BranchMnemonic,
				operand.BranchAddress,
			))
		}
	}

	if len(r.DataFlow.StackRegisterComparisons) > 0 {
		rows = append(
			rows,
			"",
			"Register-mediated stack comparisons:",
		)
	}

	for i, comparison := range r.DataFlow.StackRegisterComparisons {

		if !fullReport && i >= 12 {
			rows = append(rows, fmt.Sprintf(
				"... %d additional comparisons in saved report",
				len(r.DataFlow.StackRegisterComparisons)-i,
			))

			break
		}

		rows = append(rows, fmt.Sprintf(
			"%q (section %d): load %#x, compare %#x, register %s",
			comparison.Function,
			comparison.Section,
			comparison.LoadAddress,
			comparison.CompareAddress,
			comparison.Register,
		))

		if comparison.Source.Location.Kind ==
			"stack-address" {

			rows = append(rows, fmt.Sprintf(
				"Memory source: %s, width=%d bytes",
				comparison.Source.Location.String(),
				comparison.Source.SizeBytes,
			))
		}

		rows = append(
			rows,
			"Comparison: "+comparison.Mnemonic,
		)

		if comparison.SelfTest {
			rows = append(
				rows,
				"Register self-test observed.",
			)
		}

		if comparison.HasImmediate {
			rows = append(rows, fmt.Sprintf(
				"Immediate operand: %#x",
				comparison.Immediate,
			))
		}

		if comparison.BranchMnemonic != "" {
			rows = append(rows, fmt.Sprintf(
				"Following conditional branch: %s at %#x",
				comparison.BranchMnemonic,
				comparison.BranchAddress,
			))
		}
	}

	return rows
}
