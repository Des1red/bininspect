package guidance

import (
	"debug/elf"

	"bininspect/internal/analyzer/cfg"
	"bininspect/internal/analyzer/dataflow"
	"bininspect/internal/analyzer/functions"
	"bininspect/internal/analyzer/provenance"
	"bininspect/internal/analyzer/security"
	"bininspect/internal/binary"
)

// NewContext collects existing analysis results and
// indexes available call traces.
//
// No additional binary analysis is performed.
func NewContext(
	info binary.Info,
	elfType elf.Type,
	graphs []cfg.Graph,
	recovered []functions.Function,
	flow dataflow.Result,
	protections security.Result,
) *Context {
	sources := provenance.Discover(flow)

	ctx := &Context{
		Info:         info,
		ELFType:      elfType,
		Graphs:       graphs,
		Functions:    recovered,
		DataFlow:     flow,
		Security:     protections,
		InputSources: sources,

		callTraces: make(
			map[Location][]dataflow.CallTrace,
			len(flow.Calls),
		),

		inputSources: make(
			map[provenance.Location]provenance.Source,
			len(sources.Sources),
		),
	}

	for _, trace := range flow.Calls {
		location := Location{
			Section: trace.Section,
			Address: trace.Address,
		}

		ctx.callTraces[location] = append(
			ctx.callTraces[location],
			trace,
		)
	}

	for _, source := range sources.Sources {
		ctx.inputSources[source.Location] = source
	}

	return ctx
}

// LookupCall returns a call trace only when attribution
// is unambiguous.
//
// The data-flow engine can merge multiple function
// contexts into a single ambiguous-owner trace.
func (ctx *Context) LookupCall(
	location Location,
) CallEvidence {
	if ctx == nil {
		return CallEvidence{
			Status: TraceMissing,
		}
	}

	traces := ctx.callTraces[location]

	switch len(traces) {
	case 0:
		return CallEvidence{
			Status: TraceMissing,
		}

	case 1:
		if traces[0].Function == "ambiguous owner" {
			return CallEvidence{
				Status: TraceAmbiguous,
				Count:  1,
			}
		}

		return CallEvidence{
			Status: TraceUnique,
			Trace:  traces[0],
			Count:  1,
		}

	default:
		return CallEvidence{
			Status: TraceAmbiguous,
			Count:  len(traces),
		}
	}
}

// LookupInputSource returns a discovered input-related
// reference at the requested section and address.
func (ctx *Context) LookupInputSource(
	location Location,
) (provenance.Source, bool) {
	if ctx == nil {
		return provenance.Source{}, false
	}

	key := provenance.Location{
		Section: location.Section,
		Address: location.Address,
	}

	source, found := ctx.inputSources[key]

	return source, found
}

// HasDataFlow indicates whether register, stack and
// argument analysis is implemented for the binary.
func (ctx *Context) HasDataFlow() bool {
	return ctx != nil && ctx.DataFlow.Supported
}

// IsRelocatable identifies section-relative ELF objects.
func (ctx *Context) IsRelocatable() bool {
	return ctx != nil && ctx.ELFType == elf.ET_REL
}
