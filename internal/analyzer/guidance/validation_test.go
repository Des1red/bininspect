package guidance

import (
	"debug/elf"
	"testing"

	"bininspect/internal/analyzer/provenance"
	"bininspect/internal/analyzer/security"
)

func TestValidationPlanSelection(t *testing.T) {
	tests := []struct {
		name    string
		kind    Kind
		api     string
		elfType elf.Type
		pie     string
		input   *InputEvidence
		want    ValidationAction
		command bool
	}{
		{
			name:    "observed stdin",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_EXEC,

			input: &InputEvidence{
				Status:  InputSourceReference,
				API:     "gets",
				Channel: provenance.ChannelStdin,
			},

			want:    ActionBaselineInput,
			command: true,
		},
		{
			name:    "missing input evidence",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_EXEC,
			want:    ActionInspectOperation,
			command: true,
		},
		{
			name:    "unknown input format",
			kind:    KindAPICall,
			api:     "scanf",
			elfType: elf.ET_EXEC,

			input: &InputEvidence{
				Status:  InputSourceReference,
				API:     "scanf",
				Channel: provenance.ChannelStdin,
			},

			want:    ActionInspectOperation,
			command: true,
		},
		{
			name:    "unknown copy source",
			kind:    KindAPICall,
			api:     "strcpy",
			elfType: elf.ET_EXEC,
			want:    ActionInspectOperation,
			command: true,
		},
		{
			name:    "relocatable object",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_REL,
			want:    ActionInspectObject,
			command: true,
		},
		{
			name:    "shared library",
			kind:    KindAPICall,
			api:     "gets",
			elfType: elf.ET_DYN,
			pie:     "not-applicable",
			want:    ActionInspectELF,
			command: true,
		},
		{
			name:    "hardening",
			kind:    KindHardening,
			elfType: elf.ET_EXEC,
			want:    ActionInspectELF,
			command: true,
		},
		{
			name:    "unconfirmed import",
			kind:    KindAPIImport,
			api:     "gets",
			elfType: elf.ET_EXEC,
			want:    ActionManualReview,
			command: false,
		},
		{
			name:    "unknown finding",
			kind:    KindUnknown,
			elfType: elf.ET_EXEC,
			want:    ActionManualReview,
			command: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := &Context{
				ELFType: test.elfType,

				Security: security.Result{
					PIE: security.Check{
						Status: test.pie,
					},
				},
			}

			subject := Subject{
				Kind: test.kind,
				API:  test.api,

				HasLocation: test.kind == KindAPICall,
			}

			guide := &ManualGuidance{
				Input: test.input,
			}

			plan := buildValidationPlan(
				ctx,
				subject,
				guide,
			)

			if plan == nil {
				t.Fatal("missing validation plan")
			}

			if plan.Action != test.want {
				t.Fatalf(
					"action=%s, want=%s",
					plan.Action,
					test.want,
				)
			}

			if plan.CommandAllowed != test.command {
				t.Fatalf(
					"command=%t, want=%t",
					plan.CommandAllowed,
					test.command,
				)
			}

			if plan.Objective == "" ||
				plan.Status == "" ||
				plan.Reason == "" ||
				plan.Expected == "" {

				t.Fatal("incomplete validation plan")
			}
		})
	}
}

func TestValidationInputDisagreement(t *testing.T) {
	ctx := &Context{
		ELFType: elf.ET_EXEC,
	}

	guide := &ManualGuidance{
		Input: &InputEvidence{
			Status:  InputSourceReference,
			API:     "scanf",
			Channel: provenance.ChannelStdin,
		},
	}

	plan := buildValidationPlan(
		ctx,
		Subject{
			Kind:        KindAPICall,
			API:         "gets",
			HasLocation: true,
		},
		guide,
	)

	if plan.Action == ActionBaselineInput {
		t.Fatal("mismatched input evidence was trusted")
	}

	if plan.Objective != ObjectiveInvestigateInput {
		t.Fatal("incorrect validation objective")
	}
}

func TestValidationMissingEvidencePreserved(t *testing.T) {
	guide := &ManualGuidance{
		MissingEvidence: []string{
			"Destination capacity",
			"Runtime reachability",
		},
	}

	plan := buildValidationPlan(
		nil,
		Subject{Kind: KindAPICall},
		guide,
	)

	if len(plan.MissingEvidence) != 2 {
		t.Fatal("missing evidence was lost")
	}

	plan.MissingEvidence[0] = "Modified"

	if guide.MissingEvidence[0] == "Modified" {
		t.Fatal("validation plan mutated original guidance")
	}
}

func TestValidationNilContext(t *testing.T) {
	plan := buildValidationPlan(
		nil,
		Subject{
			Kind:        KindAPICall,
			API:         "gets",
			HasLocation: true,
		},
		nil,
	)

	if plan.CommandAllowed {
		t.Fatal("command allowed without binary context")
	}

	if plan.Status != ValidationNeedsReview {
		t.Fatal("incorrect validation status")
	}
}

func TestValidationMissingLocation(t *testing.T) {
	ctx := &Context{
		ELFType: elf.ET_EXEC,
	}

	plan := buildValidationPlan(
		ctx,
		Subject{
			Kind: KindAPICall,
			API:  "gets",
		},
		nil,
	)

	if plan.CommandAllowed {
		t.Fatal("command allowed without call-site location")
	}
}
