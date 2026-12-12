package report

import (
	"fmt"
	"strings"

	"bininspect/internal/analyzer/findings"
)

// uniqueGuidanceText removes empty and duplicate entries
// while preserving their original order.
func uniqueGuidanceText(
	items []string,
	excluded []string,
) []string {
	seen := make(
		map[string]struct{},
		len(items)+len(excluded),
	)

	for _, item := range excluded {
		value := strings.TrimSpace(item)

		if value != "" {
			seen[value] = struct{}{}
		}
	}

	result := make([]string, 0, len(items))

	for _, item := range items {
		value := strings.TrimSpace(item)

		if value == "" {
			continue
		}

		if _, exists := seen[value]; exists {
			continue
		}

		seen[value] = struct{}{}

		result = append(result, value)
	}

	return result
}

// appendGuidanceSection appends a titled section only
// when meaningful content is available.
func appendGuidanceSection(
	rows []string,
	title string,
	items []string,
) []string {
	if len(items) == 0 {
		return rows
	}

	rows = append(
		rows,
		"",
		title,
	)

	for _, item := range items {
		rows = append(
			rows,
			"- "+item,
		)
	}

	return rows
}

// manualGuidanceRows converts guidance into report rows.
//
// Rendering is delegated to the parent finding box so
// that guidance remains associated with its finding.
func manualGuidanceRows(
	finding findings.Finding,
	displayedEvidence []string,
) []string {
	guide := finding.ManualGuidance

	if guide == nil {
		return nil
	}

	rows := []string{
		"",
		"MANUAL VALIDATION GUIDANCE",
	}

	if guide.Status != "" {
		rows = append(
			rows,
			"Status: "+guide.Status,
		)
	}

	// Avoid repeating the original finding description.
	hypothesis := strings.TrimSpace(
		guide.Hypothesis,
	)

	if hypothesis != "" &&
		hypothesis != strings.TrimSpace(
			finding.Description,
		) &&
		hypothesis != strings.TrimSpace(
			finding.Title,
		) {
		rows = append(
			rows,
			"Hypothesis: "+hypothesis,
		)
	}

	// Suppress only evidence already displayed inside
	// this finding, not evidence omitted by terminal
	// truncation.
	evidence := uniqueGuidanceText(
		guide.Evidence,
		displayedEvidence,
	)

	rows = appendGuidanceSection(
		rows,
		"RECOVERED EVIDENCE",
		evidence,
	)

	missing := uniqueGuidanceText(
		guide.MissingEvidence,
		nil,
	)

	rows = appendGuidanceSection(
		rows,
		"MISSING EVIDENCE",
		missing,
	)

	// The recommendation is already included in the
	// parent finding. Avoid displaying it twice.
	var excludedSteps []string

	recommendation := strings.TrimSpace(
		finding.Recommendation,
	)

	if recommendation != "" {
		excludedSteps = append(
			excludedSteps,
			recommendation,
			"Review remediation: "+recommendation,
		)
	}

	steps := uniqueGuidanceText(
		guide.Steps,
		excludedSteps,
	)

	if len(steps) != 0 {
		rows = append(
			rows,
			"",
			"VALIDATION STEPS",
		)

		for i, step := range steps {
			rows = append(
				rows,
				fmt.Sprintf(
					"Step %d: %s",
					i+1,
					step,
				),
			)
		}
	}

	if guide.Expected != "" {
		rows = append(
			rows,
			"",
			"EXPECTED EVIDENCE",
			guide.Expected,
		)
	}

	if guide.Limitations != "" {
		rows = append(
			rows,
			"",
			"LIMITATIONS",
			guide.Limitations,
		)
	}

	return rows
}
