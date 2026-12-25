//go:build windows

package inventory

import "golang.org/x/sys/windows"

// systemDriveType is GetDriveTypeW for a drive root such as `Z:\`; it reads the local mapping and
// never touches the share.
func systemDriveType(root string) uint32 {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0
	}
	return windows.GetDriveType(p)
}
