//go:build windows

package report

import (
	"errors"
	"strconv"
	"syscall"
)

// creationTokenString renders a FILETIME as its native decimal 100ns ticks
// (uint64 high<<32|low — never Nanoseconds(), which overflows int64 for any
// modern date). Windows creation FILETIME is the kernel's stamp for this
// exact process incarnation; opaque — equality only.
func creationTokenString(ft syscall.Filetime) string {
	return strconv.FormatUint(uint64(ft.HighDateTime)<<32|uint64(ft.LowDateTime), 10)
}

// selfCreationToken returns this process's creation FILETIME via
// GetProcessTimes on itself.
func selfCreationToken() (string, error) {
	var created, exit, kernel, user syscall.Filetime
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", err
	}
	if err := syscall.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		return "", err
	}
	return creationTokenString(created), nil
}

// processQueryLimitedInformation is the least-privileged handle that still
// allows GetProcessTimes.
const processQueryLimitedInformation = 0x1000

// processMatchesToken reports whether pid is alive AND was created with the
// given token (same incarnation, not a reused pid). Access-denied on an
// existing process counts as alive: the probe cannot disprove liveness.
func processMatchesToken(pid int, created string) bool {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return errors.Is(err, syscall.ERROR_ACCESS_DENIED)
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return true // exists but unverifiable
	}
	if exit.HighDateTime != 0 || exit.LowDateTime != 0 {
		return false // terminated; the object survives only via open handles
	}
	return creationTokenString(creation) == created
}
