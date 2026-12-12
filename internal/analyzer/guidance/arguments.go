package guidance

import "bininspect/internal/analyzer/dataflow"

type argumentRole string

const (
	roleDestination  argumentRole = "destination"
	roleSource       argumentRole = "source"
	roleFormat       argumentRole = "format string"
	roleStream       argumentRole = "input stream"
	roleArgumentList argumentRole = "variadic argument list"
)

type argumentSpec struct {
	Position int
	Role     argumentRole
}

// apiArguments describes the fixed arguments of each
// currently supported API.
//
// Variadic destination objects cannot be identified
// reliably without analyzing the associated format.
func apiArguments(name string) []argumentSpec {
	switch name {
	case "gets":
		return []argumentSpec{
			{1, roleDestination},
		}

	case "strcpy", "strcat":
		return []argumentSpec{
			{1, roleDestination},
			{2, roleSource},
		}

	case "sprintf":
		return []argumentSpec{
			{1, roleDestination},
			{2, roleFormat},
		}

	case "vsprintf":
		return []argumentSpec{
			{1, roleDestination},
			{2, roleFormat},
			{3, roleArgumentList},
		}

	case "scanf":
		return []argumentSpec{
			{1, roleFormat},
		}

	case "sscanf":
		return []argumentSpec{
			{1, roleSource},
			{2, roleFormat},
		}

	case "fscanf":
		return []argumentSpec{
			{1, roleStream},
			{2, roleFormat},
		}

	default:
		return nil
	}
}

// lookupArgument searches by ABI argument position,
// not by the argument's index in the slice.
//
// Duplicate positions are treated as ambiguous.
func lookupArgument(
	args []dataflow.Argument,
	position int,
) (dataflow.Argument, bool) {
	var result dataflow.Argument
	found := false

	for _, arg := range args {
		if arg.Position != position {
			continue
		}

		if found {
			return dataflow.Argument{}, false
		}

		result = arg
		found = true
	}

	return result, found
}

// classifyArgument describes an abstract value without
// assuming that a constant is a valid pointer or that
// a stack reference identifies a complete object.
func classifyArgument(
	value dataflow.Value,
) string {
	switch value.Kind {
	case "stack-address":
		return "modeled stack reference"

	case "constant":
		return "modeled constant; interpretation unverified"

	default:
		return "unknown"
	}
}
