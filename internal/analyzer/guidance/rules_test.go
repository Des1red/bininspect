package guidance

import (
	"strings"
	"testing"
)

func TestAPIRuleCoverage(t *testing.T) {
	tests := []struct {
		api      string
		expected string
	}{
		{
			"gets",
			"input length",
		},
		{
			"strcpy",
			"complete string copy",
		},
		{
			"strcat",
			"concatenated string",
		},
		{
			"sprintf",
			"formatted output",
		},
		{
			"vsprintf",
			"formatted output",
		},
		{
			"scanf",
			"formatted input",
		},
		{
			"sscanf",
			"formatted input",
		},
		{
			"fscanf",
			"formatted input",
		},
	}

	for _, test := range tests {
		t.Run(test.api, func(t *testing.T) {
			rule, ok := apiRule(test.api)

			if !ok {
				t.Fatal("missing specialized API rule")
			}

			if len(rule.Steps) == 0 {
				t.Fatal("missing validation steps")
			}

			if !strings.Contains(
				rule.Expected,
				test.expected,
			) {
				t.Fatalf(
					"unexpected evidence requirement: %s",
					rule.Expected,
				)
			}
		})
	}
}

func TestHardeningRuleCoverage(t *testing.T) {
	tests := []struct {
		id       string
		expected string
	}{
		{
			"SEC-EXECSTACK",
			"PT_GNU_STACK",
		},
		{
			"SEC-RWX",
			"PT_LOAD",
		},
		{
			"SEC-NONPIE",
			"position-independent",
		},
		{
			"SEC-RELRO",
			"PT_GNU_RELRO",
		},
		{
			"SEC-PARTIAL-RELRO",
			"immediate-binding",
		},
	}

	for _, test := range tests {
		t.Run(test.id, func(t *testing.T) {
			rule, ok := hardeningRule(test.id)

			if !ok {
				t.Fatal("missing hardening rule")
			}

			if rule.Expected == "" {
				t.Fatal("missing expected evidence")
			}

			steps := strings.Join(
				rule.Steps,
				"\n",
			)

			if !strings.Contains(
				steps,
				test.expected,
			) {
				t.Fatalf(
					"missing hardening evidence: %s",
					steps,
				)
			}
		})
	}
}

func TestUnknownRules(t *testing.T) {
	if _, ok := apiRule("unknown"); ok {
		t.Fatal("unexpected API rule")
	}

	if _, ok := hardeningRule("SEC-UNKNOWN"); ok {
		t.Fatal("unexpected hardening rule")
	}
}

func TestSpecializedAPIIntegration(t *testing.T) {
	guide := Generate(
		nil,
		Subject{
			Kind: KindAPICall,
			API:  "strcat",
		},
	)

	steps := strings.Join(
		guide.Steps,
		"\n",
	)

	if !strings.Contains(
		steps,
		"remaining destination capacity",
	) {
		t.Fatal("specialized guidance was not applied")
	}

	if !strings.Contains(
		guide.Expected,
		"concatenated string",
	) {
		t.Fatal("specialized expected evidence missing")
	}

	if guide.Limitations == "" {
		t.Fatal("original limitations were lost")
	}
}

func TestSpecializedHardeningIntegration(t *testing.T) {
	guide := Generate(
		nil,
		Subject{
			ID:   "SEC-EXECSTACK",
			Kind: KindHardening,
		},
	)

	if !strings.Contains(
		strings.Join(guide.Steps, "\n"),
		"PT_GNU_STACK",
	) {
		t.Fatal("hardening rule was not applied")
	}
}

func TestImportDoesNotReceiveCallRule(t *testing.T) {
	guide := Generate(
		nil,
		Subject{
			Kind: KindAPIImport,
			API:  "strcat",
		},
	)

	if strings.Contains(
		strings.Join(guide.Steps, "\n"),
		"remaining destination capacity",
	) {
		t.Fatal(
			"import-only finding received call-specific guidance",
		)
	}

	if guide.Status != "Unconfirmed API reference" {
		t.Fatal("import status changed")
	}
}

func TestUnknownAPIFallback(t *testing.T) {
	guide := Generate(
		nil,
		Subject{
			Kind: KindAPICall,
			API:  "future_api",
		},
	)

	if guide.Expected == "" ||
		guide.Limitations == "" ||
		len(guide.Steps) == 0 {
		t.Fatal("generic API fallback is incomplete")
	}
}

func TestApplyRulePreservesMetadata(t *testing.T) {
	guide := &ManualGuidance{
		Status:      "Original status",
		Hypothesis:  "Original hypothesis",
		Limitations: "Original limitations",
		Steps:       []string{"Original step"},
	}

	applyRule(
		guide,
		validationRule{
			Steps:    []string{"Additional step"},
			Expected: "Additional evidence",
		},
	)

	if guide.Status != "Original status" ||
		guide.Hypothesis != "Original hypothesis" ||
		guide.Limitations != "Original limitations" {
		t.Fatal("rule modified original metadata")
	}

	if len(guide.Steps) != 2 ||
		guide.Steps[0] != "Original step" {
		t.Fatal("original steps were not preserved")
	}

	if guide.Expected != "Additional evidence" {
		t.Fatal("expected evidence was not updated")
	}
}
