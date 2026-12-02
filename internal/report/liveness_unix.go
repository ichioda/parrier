//go:build !windows

package report

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// selfCreationToken returns /proc/self/stat field 22 (starttime ticks): the
// kernel's creation stamp for this exact process incarnation. Opaque — the
// detector compares it for equality only.
func selfCreationToken() (string, error) {
	return statStartTime("/proc/self/stat")
}

// statStartTime extracts the starttime field from a /proc/<pid>/stat line.
// The comm field (2) can contain spaces and parens, so parsing starts after
// the last ')': field 22 is then index 19 of the remainder.
func statStartTime(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	rest := raw[strings.LastIndexByte(string(raw), ')')+1:]
	fields := strings.Fields(string(rest))
	if len(fields) < 20 {
		return "", fmt.Errorf("short stat line %s", path)
	}
	return fields[19], nil
}

// processMatchesToken reports whether pid is alive AND carries the given
// creation token (same process incarnation, not a reused pid). A live pid we
// cannot inspect counts as alive: the probe must not disprove liveness it
// cannot check, or a second engine would be invited into a running dir.
func processMatchesToken(pid int, created string) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		// ESRCH: no such process. EPERM: the process exists but is not ours.
		return errors.Is(err, syscall.EPERM)
	}
	start, err := statStartTime("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true // alive but unreadable (cannot disprove)
	}
	return start == created
}
