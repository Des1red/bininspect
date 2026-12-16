package provenance

import (
	"sort"

	"bininspect/internal/analyzer/dataflow"
)

type observation struct {
	api      string
	evidence EvidenceKind
	conflict bool
}

// Discover inventories named input-related references
// from existing static analysis results.
//
// No target execution or additional decoding occurs.
func Discover(flow dataflow.Result) Result {
	observations := make(
		map[Location]observation,
		len(flow.Calls)+len(flow.UntracedCalls),
	)

	add := func(
		location Location,
		target string,
		evidence EvidenceKind,
	) {
		name := normalizeAPI(target)

		existing, found := observations[location]

		if !found {
			observations[location] = observation{
				api:      name,
				evidence: evidence,
			}
			return
		}

		// Conflicting target names must not produce
		// a definitive source classification.
		if existing.api != name {
			existing.conflict = true
		}

		if evidence == EvidenceTrace {
			existing.evidence = EvidenceTrace
		}

		observations[location] = existing
	}

	for _, call := range flow.Calls {
		add(
			Location{
				Section: call.Section,
				Address: call.Address,
			},
			call.Target,
			EvidenceTrace,
		)
	}

	for _, call := range flow.UntracedCalls {
		add(
			Location{
				Section: call.Section,
				Address: call.Address,
			},
			call.Target,
			EvidenceDecoded,
		)
	}

	var result Result

	for location, item := range observations {
		if item.conflict {
			continue
		}

		channel, known := classifySource(item.api)
		if !known {
			continue
		}

		result.Sources = append(
			result.Sources,
			Source{
				Location: location,
				API:      item.api,
				Channel:  channel,
				Evidence: item.evidence,
			},
		)
	}

	sort.Slice(
		result.Sources,
		func(i, j int) bool {
			a := result.Sources[i].Location
			b := result.Sources[j].Location

			if a.Section != b.Section {
				return a.Section < b.Section
			}

			return a.Address < b.Address
		},
	)

	return result
}
