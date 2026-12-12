package guidance

func executableStackRule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the PT_GNU_STACK program header.",

			"Confirm whether executable stack permissions are requested.",

			"Determine whether the application has a legitimate requirement for executable stack memory.",

			"Review compiler, linker and assembly configuration responsible for the stack permissions.",
		},

		Expected: "Confirmation that executable stack permissions are either required and documented or can be safely removed.",
	}
}

func writableExecutableRule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the permissions of PT_LOAD program headers.",

			"Identify segments requesting both writable and executable permissions.",

			"Determine whether the overlapping permissions are necessary for the application's operation.",

			"Review linker configuration and opportunities to separate writable data from executable code.",
		},

		Expected: "Confirmation that writable and executable memory mappings are justified or can be eliminated.",
	}
}

func nonPIERule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the ELF file type and executable classification.",

			"Determine whether position-independent execution is supported by the build configuration.",

			"Distinguish executable randomization compatibility from operating-system ASLR enforcement.",

			"Review whether the application can be rebuilt as a position-independent executable.",
		},

		Expected: "Confirmation of the executable's position-independence properties and applicable remediation.",
	}
}

func missingRELRORule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the program headers for PT_GNU_RELRO.",

			"Determine whether relocation protection is applicable to the binary.",

			"Review the linker configuration responsible for relocation protection.",

			"Evaluate rebuilding with appropriate RELRO settings.",
		},

		Expected: "Confirmation of whether relocation protection is requested by the ELF binary.",
	}
}

func partialRELRORule() validationRule {
	return validationRule{
		Steps: []string{
			"Review the PT_GNU_RELRO program header.",

			"Review the dynamic metadata for immediate-binding indicators.",

			"Determine whether immediate binding is compatible with application requirements.",

			"Review linker configuration for full RELRO.",
		},

		Expected: "Confirmation of partial relocation protection and whether full RELRO can be enabled.",
	}
}
