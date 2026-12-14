package hostinfo

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
)

// memoryStatusEx is MEMORYSTATUSEX.
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memStatus() (memoryStatusEx, bool) {
	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	return m, r != 0
}

// RAMMB returns total host memory in MiB.
func RAMMB() int64 {
	m, ok := memStatus()
	if !ok {
		return 0
	}
	return int64(m.TotalPhys >> 20)
}

// RAMUsedMB returns host memory in use (total - available) in MiB.
func RAMUsedMB() int64 {
	m, ok := memStatus()
	if !ok || m.AvailPhys > m.TotalPhys {
		return 0
	}
	return int64((m.TotalPhys - m.AvailPhys) >> 20)
}

var (
	cpuMu               sync.Mutex
	lastIdle, lastTotal uint64
)

func ft(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

// CPUPercent returns host CPU utilisation since the previous call (0-100).
func CPUPercent() float64 {
	var idle, kernel, user windows.Filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0
	}
	// Kernel time includes idle time.
	total, id := ft(kernel)+ft(user), ft(idle)
	cpuMu.Lock()
	defer cpuMu.Unlock()
	dt, di := total-lastTotal, id-lastIdle
	first := lastTotal == 0
	lastTotal, lastIdle = total, id
	if first || dt == 0 || di > dt {
		return 0
	}
	return 100 * float64(dt-di) / float64(dt)
}

// StorageGB returns total and free GiB of the volume holding path.
func StorageGB(path string) (total, free int64) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0
	}
	var avail, tot, totFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &tot, &totFree); err != nil {
		return 0, 0
	}
	return int64(tot >> 30), int64(avail >> 30)
}
