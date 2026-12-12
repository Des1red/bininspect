package report

import (
	"debug/elf"
	"fmt"
	"strings"

	"bininspect/internal/analyzer"
)

const (
	maxFindings        = 10
	maxFindingEvidence = 3
)

func Findings(r analyzer.Result) {
	findingsForTarget("", r)
}

func findingsForTarget(
	target string,
	r analyzer.Result,
) {
	counts := map[string]int{}

	for _, finding := range r.Findings {
		counts[strings.ToLower(finding.Severity)]++
	}

	box(
		"08  SECURITY FINDINGS",
		fmt.Sprintf(
			"Total: %d | Critical: %d | High: %d | Medium: %d | Low: %d | Informational: %d",
			len(r.Findings),
			counts["critical"],
			counts["high"],
			counts["medium"],
			counts["low"],
			counts["info"],
		),
		"API findings identify code requiring review; no finding proves exploitability.",
	)

	if len(r.Findings) == 0 {
		box(
			"NO OBSERVED FINDINGS",
			"No issue matched the implemented rules. This does not prove the binary is secure.",
		)

		return
	}

	for i, finding := range r.Findings {
		if !fullReport && i >= maxFindings {
			emitf(
				"... %d additional findings in saved report\n",
				len(r.Findings)-i,
			)

			break
		}

		rows := []string{
			"ID: " + finding.ID,

			"Category: " + finding.Category,

			"Severity: " + paint(
				statusColor(finding.Severity),
				strings.ToUpper(
					finding.Severity,
				),
			),

			"Confidence (in evidence): " +
				finding.Confidence,

			"Description: " +
				finding.Description,
		}

		if finding.HasAddress {
			addressType := "ELF address"

			if r.ELFType == elf.ET_REL {
				addressType =
					"section-relative offset"
			}

			rows = append(
				rows,
				fmt.Sprintf(
					"Location: section %d, %s %#x",
					finding.Section,
					addressType,
					finding.Address,
				),
			)
		}

		evidence := uniqueGuidanceText(
			finding.Evidence,
			nil,
		)

		displayedEvidence := evidence

		if !fullReport &&
			len(evidence) > maxFindingEvidence {
			displayedEvidence =
				evidence[:maxFindingEvidence]
		}

		rows = appendGuidanceSection(
			rows,
			"DETECTION EVIDENCE",
			displayedEvidence,
		)

		if omitted := len(evidence) -
			len(displayedEvidence); omitted > 0 {
			rows = append(
				rows,
				fmt.Sprintf(
					"... %d more evidence entries in saved report",
					omitted,
				),
			)
		}

		if finding.Recommendation != "" {
			rows = append(
				rows,
				"",
				"RECOMMENDATION",
				finding.Recommendation,
			)
		}

		// All guidance belongs inside its associated
		// finding rather than being rendered separately.
		rows = append(
			rows,
			manualGuidanceRows(
				finding,
				displayedEvidence,
			)...,
		)

		rows = append(
			rows,
			executionRows(
				finding.ManualGuidance,
				target,
			)...,
		)

		box(
			fmt.Sprintf(
				"FINDING %02d  %s",
				i+1,
				finding.Title,
			),
			rows...,
		)
	}
}
