package provenance

// Channel describes the kind of input exposed by
// an observed API reference.
type Channel string

const (
	ChannelUnknown     Channel = "unknown"
	ChannelStdin       Channel = "stdin"
	ChannelStream      Channel = "stream"
	ChannelDescriptor  Channel = "file-descriptor"
	ChannelSocket      Channel = "socket"
	ChannelEnvironment Channel = "environment"
	ChannelMemory      Channel = "memory"
	ChannelArguments   Channel = "arguments"
)

// Location identifies a section-relative or virtual
// address without merging unrelated ELF sections.
type Location struct {
	Section int
	Address uint64
}

type EvidenceKind string

const (
	EvidenceTrace   EvidenceKind = "modeled-call"
	EvidenceDecoded EvidenceKind = "decoded-call"
)

// Source describes an observed input-related API.
//
// It does not establish runtime reachability or
// propagation to another operation.
type Source struct {
	Location Location
	API      string
	Channel  Channel
	Evidence EvidenceKind
}

// Result contains the discovered input-related
// references in deterministic order.
type Result struct {
	Sources []Source
}
