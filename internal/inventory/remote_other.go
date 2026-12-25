//go:build !windows

package inventory

// systemDriveType knows no drive letters off Windows: 0 is DRIVE_UNKNOWN.
func systemDriveType(string) uint32 { return 0 }
