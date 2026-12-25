//go:build windows

package sysinfo

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procK32GetProcessMemoryInfo    = kernel32.NewProc("K32GetProcessMemoryInfo")
	procQueryUnbiasedInterruptTime = kernel32.NewProc("QueryUnbiasedInterruptTime")
)

// processMemoryCounters mirrors PROCESS_MEMORY_COUNTERS (psapi.h). SIZE_T fields are uintptr.
type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

// PeakMemoryMB is this process's peak working set. Child processes (PowerShell, winget) are
// short-lived and not included.
func PeakMemoryMB() (float64, error) {
	h, err := windows.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	var c processMemoryCounters
	c.cb = uint32(unsafe.Sizeof(c))
	r, _, callErr := procK32GetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(c.cb))
	if r == 0 {
		return 0, callErr
	}
	return float64(c.peakWorkingSetSize) / (1 << 20), nil
}

// AwakeClock does not advance while the machine sleeps or hibernates (100 ns units).
func AwakeClock() (time.Duration, error) {
	var t uint64
	r, _, callErr := procQueryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&t)))
	if r == 0 {
		return 0, callErr
	}
	return time.Duration(t) * 100, nil
}
