package provenance

import "strings"

// normalizeAPI removes supported libc symbol
// versioning and naming prefixes.
func normalizeAPI(name string) string {
	name = strings.TrimSpace(name)
	name = strings.SplitN(name, "@", 2)[0]

	return strings.TrimPrefix(
		name,
		"__isoc99_",
	)
}

// classifySource describes the input semantics of
// an API, not the origin of a particular runtime value.
func classifySource(name string) (Channel, bool) {
	switch normalizeAPI(name) {
	case "gets",
		"getchar",
		"getchar_unlocked",
		"scanf",
		"vscanf":

		return ChannelStdin, true

	case "fgets",
		"fgetc",
		"getc",
		"fread",
		"fscanf",
		"vfscanf",
		"getline",
		"getdelim":

		return ChannelStream, true

	case "read",
		"pread",
		"pread64",
		"readv":

		return ChannelDescriptor, true

	case "recv",
		"recvfrom",
		"recvmsg":

		return ChannelSocket, true

	case "getenv",
		"secure_getenv":

		return ChannelEnvironment, true

	case "sscanf",
		"vsscanf":

		return ChannelMemory, true

	default:
		return ChannelUnknown, false
	}
}
