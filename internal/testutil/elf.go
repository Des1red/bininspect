package testutil

import (
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// HostELF discovers a system binary without assuming
// a specific filesystem layout or operating system.
func HostELF(
	t *testing.T,
	name string,
) string {
	t.Helper()

	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("host binary %q unavailable: %v", name, err)
	}

	validateELF(t, path, false)

	return path
}

// ProbeELF requires an explicitly selected binary.
//
// Development probes are optional and should not
// depend on whichever ls happens to be installed.
func ProbeELF(t *testing.T) string {
	t.Helper()

	path := os.Getenv("BININSPECT_PROBE_TARGET")

	if path == "" {
		t.Skip("set BININSPECT_PROBE_TARGET to enable diagnostic probes")
	}

	validateELF(t, path, true)

	return path
}

func validateELF(
	t *testing.T,
	path string,
	required bool,
) {
	t.Helper()

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	var magic [4]byte

	_, err = io.ReadFull(file, magic[:])
	if err != nil || string(magic[:]) != "\x7fELF" {
		if required {
			t.Fatalf("probe target is not ELF: %s", path)
		}

		t.Skipf("host binary is not ELF: %s", path)
	}

	parsed, err := elf.NewFile(file)
	if err != nil {
		t.Fatalf("invalid ELF file %s: %v", path, err)
	}

	t.Logf(
		"ELF target=%s machine=%s class=%s type=%s",
		path,
		parsed.Machine,
		parsed.Class,
		parsed.Type,
	)
}

// ProbeAddress reads an address required by a
// binary-specific diagnostic probe.
func ProbeAddress(
	t *testing.T,
	name string,
) uint64 {
	t.Helper()

	raw := os.Getenv(name)

	if raw == "" {
		t.Skipf("set %s to enable this address-specific probe", name)
	}

	address, err := strconv.ParseUint(raw, 0, 64)
	if err != nil {
		t.Fatalf("invalid %s: %v", name, err)
	}

	return address
}
