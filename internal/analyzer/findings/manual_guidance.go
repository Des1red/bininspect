package findings

import "bininspect/internal/analyzer/guidance"

// ManualGuidance preserves the existing findings
// interface while delegating its implementation to
// the independent guidance package.
type ManualGuidance = guidance.ManualGuidance

// AddManualGuidance enriches findings without modifying
// their original detection evidence, severity or confidence.
func AddManualGuidance(
	items []Finding,
	ctx *guidance.Context,
) []Finding {
	out := append([]Finding(nil), items...)

	for i := range out {
		finding := &out[i]

		subject := guidance.Subject{
			ID:             finding.ID,
			Kind:           finding.Kind,
			API:            finding.API,
			Title:          finding.Title,
			Description:    finding.Description,
			Recommendation: finding.Recommendation,

			Location: guidance.Location{
				Section: finding.Section,
				Address: finding.Address,
			},

			HasLocation: finding.HasAddress,
		}

		finding.ManualGuidance = guidance.Generate(
			ctx,
			subject,
		)
	}

	return out
}
