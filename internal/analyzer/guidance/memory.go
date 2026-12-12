package guidance

func unboundedInputRule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the destination object's allocation and lifetime.",

			"Determine whether the destination has an independently established capacity.",

			"Review whether input length is constrained before the operation.",

			"Verify memory safety using an instrumented build when source code is available.",

			"Review replacement with a bounded input API.",
		},

		Expected: "Evidence establishing whether input length is constrained by the destination object's actual capacity.",
	}
}

func stringCopyRule() validationRule {
	return validationRule{
		Steps: []string{
			"Identify the source string and destination object.",

			"Determine the actual destination capacity.",

			"Review whether the source is guaranteed to be null-terminated.",

			"Verify that the destination accommodates the source string and its terminating null byte.",

			"Review whether the caller performs sufficient length validation.",
		},

		Expected: "Evidence establishing that the destination capacity is sufficient for the complete string copy.",
	}
}

func stringAppendRule() validationRule {
	return validationRule{
		Steps: []string{
			"Identify the source string and existing destination string.",

			"Determine the destination object's total capacity.",

			"Review whether both strings are properly null-terminated.",

			"Verify that the remaining destination capacity is sufficient for the appended string.",

			"Review cumulative writes to the destination across repeated operations.",
		},

		Expected: "Evidence establishing that the complete concatenated string remains within the destination object's bounds.",
	}
}
