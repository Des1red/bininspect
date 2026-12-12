package guidance

func formattedOutputRule() validationRule {
	return validationRule{
		Steps: []string{
			"Identify the destination object and format string.",

			"Determine whether the format string is fixed or dynamically constructed.",

			"Review the expected argument types against the format conversions.",

			"Determine whether the maximum formatted output fits within the destination capacity.",

			"Review replacement with a size-aware formatting API.",
		},

		Expected: "Evidence establishing that formatted output is type-correct and bounded by the destination capacity.",
	}
}

func formattedInputRule() validationRule {
	return validationRule{
		Steps: []string{
			"Identify the format string and associated destination objects.",

			"Review the format conversions and their field-width constraints.",

			"Verify that destination argument types match the conversion requirements.",

			"Review whether destination capacities are sufficient for the requested conversions.",

			"Verify that conversion return values are checked before destination values are used.",
		},

		Expected: "Evidence establishing that formatted input respects destination capacities and conversion requirements.",
	}
}
