package report

import (
	"bytes"
	"debug/elf"
	"fmt"
	"strings"
	"testing"

	"bininspect/internal/analyzer"
	"bininspect/internal/analyzer/findings"
)

func TestUniqueGuidanceText(t *testing.T) {
	items := []string{
		"",
		" ",
		"First",
		"Second",
		"First",
		" Second ",
		"Third",
	}

	got := uniqueGuidanceText(
		items,
		[]string{"Second"},
	)

	if len(got) != 2 ||
		got[0] != "First" ||
		got[1] != "Third" {
		t.Fatalf(
			"unexpected unique rows: %+v",
			got,
		)
	}
}

func TestManualGuidanceRowsNil(t *testing.T) {
	got := manualGuidanceRows(
		findings.Finding{},
		nil,
	)

	if len(got) != 0 {
		t.Fatal(
			"nil guidance generated report rows",
		)
	}
}

func TestManualGuidanceRows(t *testing.T) {
	finding := findings.Finding{
		Title:          "Example finding",
		Description:    "Original description",
		Recommendation: "Validate bounds.",

		ManualGuidance: &findings.ManualGuidance{
			Status:     "Requires verification",
			Hypothesis: "Original description",

			Evidence: []string{
				"Existing evidence",
				"Additional evidence",
				"Additional evidence",
			},

			MissingEvidence: []string{
				"Destination capacity",
				"Destination capacity",
			},

			Steps: []string{
				"Inspect the operation.",
				"Inspect the operation.",
				"Review remediation: Validate bounds.",
				"Verify the constraints.",
			},

			Expected:    "Independent confirmation.",
			Limitations: "Runtime behavior is unknown.",
		},
	}

	rows := manualGuidanceRows(
		finding,
		[]string{"Existing evidence"},
	)

	output := strings.Join(rows, "\n")

	for _, expected := range []string{
		"MANUAL VALIDATION GUIDANCE",
		"Status: Requires verification",
		"RECOVERED EVIDENCE",
		"Additional evidence",
		"MISSING EVIDENCE",
		"Destination capacity",
		"VALIDATION STEPS",
		"Step 1: Inspect the operation.",
		"Step 2: Verify the constraints.",
		"EXPECTED EVIDENCE",
		"Independent confirmation.",
		"LIMITATIONS",
		"Runtime behavior is unknown.",
	} {
		if !strings.Contains(
			output,
			expected,
		) {
			t.Fatalf(
				"missing guidance content: %s",
				expected,
			)
		}
	}

	for _, duplicate := range []string{
		"Original description",
		"Existing evidence",
		"Review remediation:",
	} {
		if strings.Contains(
			output,
			duplicate,
		) {
			t.Fatalf(
				"duplicate content retained: %s",
				duplicate,
			)
		}
	}

	for _, value := range []string{
		"Additional evidence",
		"Destination capacity",
		"Inspect the operation.",
	} {
		if strings.Count(output, value) != 1 {
			t.Fatalf(
				"duplicate guidance entry: %s",
				value,
			)
		}
	}
}

func TestDistinctHypothesisPreserved(t *testing.T) {
	finding := findings.Finding{
		Description: "Original description",

		ManualGuidance: &findings.ManualGuidance{
			Hypothesis: "Additional hypothesis",
		},
	}

	output := strings.Join(
		manualGuidanceRows(finding, nil),
		"\n",
	)

	if !strings.Contains(
		output,
		"Hypothesis: Additional hypothesis",
	) {
		t.Fatal("distinct hypothesis was lost")
	}
}

// captureFindings captures report output while preserving
// the previous global rendering configuration.
//
// Tests using this helper must not run in parallel.
func captureFindings(
	t *testing.T,
	result analyzer.Result,
	full bool,
) string {
	t.Helper()

	var buffer bytes.Buffer

	oldOutput := reportOutput
	oldColors := colors
	oldFull := fullReport

	defer func() {
		reportOutput = oldOutput
		colors = oldColors
		fullReport = oldFull
	}()

	reportOutput = &buffer
	colors = false
	fullReport = full

	Findings(result)

	return buffer.String()
}

func TestFindingGuidanceOrdering(t *testing.T) {
	result := analyzer.Result{
		Findings: []findings.Finding{
			{
				ID:          "FIRST",
				Title:       "First finding",
				Severity:    "high",
				Description: "First description",

				ManualGuidance: &findings.ManualGuidance{
					Expected: "First expected result.",
				},
			},
			{
				ID:          "SECOND",
				Title:       "Second finding",
				Severity:    "medium",
				Description: "Second description",

				ManualGuidance: &findings.ManualGuidance{
					Expected: "Second expected result.",
				},
			},
		},
	}

	output := captureFindings(
		t,
		result,
		true,
	)

	expectedOrder := []string{
		"FINDING 01",
		"First expected result.",
		"FINDING 02",
		"Second expected result.",
	}

	previous := -1

	for _, expected := range expectedOrder {
		index := strings.Index(
			output,
			expected,
		)

		if index < 0 || index <= previous {
			t.Fatalf(
				"incorrect report order: %s",
				expected,
			)
		}

		previous = index
	}

	// Every finding and section header should have
	// a matching closing box.
	if strings.Count(output, "┌") !=
		strings.Count(output, "└") {
		t.Fatal("unbalanced report boxes")
	}
}

func TestFindingReportLimits(t *testing.T) {
	var result analyzer.Result

	for i := 1; i <= 12; i++ {
		result.Findings = append(
			result.Findings,
			findings.Finding{
				ID: fmt.Sprintf(
					"FINDING-%d",
					i,
				),

				Title: fmt.Sprintf(
					"Example %d",
					i,
				),

				Severity: "medium",

				Evidence: []string{
					"Evidence one",
					"Evidence two",
					"Evidence three",
					"Evidence four",
				},

				ManualGuidance: &findings.ManualGuidance{
					MissingEvidence: []string{
						"Unverified runtime condition",
					},

					Limitations: "Independent review required.",
				},
			},
		)
	}

	terminal := captureFindings(
		t,
		result,
		false,
	)

	full := captureFindings(
		t,
		result,
		true,
	)

	if strings.Contains(
		terminal,
		"FINDING 11",
	) {
		t.Fatal(
			"terminal finding limit ignored",
		)
	}

	if strings.Contains(
		terminal,
		"Evidence four",
	) {
		t.Fatal(
			"terminal evidence limit ignored",
		)
	}

	if !strings.Contains(
		terminal,
		"2 additional findings",
	) {
		t.Fatal(
			"missing terminal truncation notice",
		)
	}

	if !strings.Contains(
		terminal,
		"Unverified runtime condition",
	) {
		t.Fatal(
			"terminal omitted missing evidence",
		)
	}

	if !strings.Contains(
		full,
		"FINDING 12",
	) {
		t.Fatal(
			"full report omitted findings",
		)
	}

	if !strings.Contains(
		full,
		"Evidence four",
	) {
		t.Fatal(
			"full report omitted evidence",
		)
	}

	if strings.Contains(
		full,
		"additional findings in saved report",
	) {
		t.Fatal(
			"full report was unexpectedly truncated",
		)
	}

	if strings.Contains(full, "\033[") {
		t.Fatal(
			"full report contains ANSI colors",
		)
	}
}

func TestOmittedEvidenceStillAvailableInGuidance(
	t *testing.T,
) {
	result := analyzer.Result{
		Findings: []findings.Finding{
			{
				Title:    "Example",
				Severity: "medium",

				Evidence: []string{
					"Evidence one",
					"Evidence two",
					"Evidence three",
					"Additional observation",
				},

				ManualGuidance: &findings.ManualGuidance{
					Evidence: []string{
						"Additional observation",
					},
				},
			},
		},
	}

	for _, full := range []bool{
		false,
		true,
	} {
		output := captureFindings(
			t,
			result,
			full,
		)

		if strings.Count(
			output,
			"Additional observation",
		) != 1 {
			t.Fatalf(
				"evidence lost or duplicated; full=%t",
				full,
			)
		}
	}
}

func TestFindingRelocatableLocation(t *testing.T) {
	result := analyzer.Result{
		ELFType: elf.ET_REL,

		Findings: []findings.Finding{
			{
				Title:      "Object finding",
				Severity:   "medium",
				Section:    4,
				Address:    0x20,
				HasAddress: true,
			},
		},
	}

	output := captureFindings(
		t,
		result,
		true,
	)

	if !strings.Contains(
		output,
		"section-relative offset 0x20",
	) {
		t.Fatal(
			"incorrect relocatable address description",
		)
	}
}
