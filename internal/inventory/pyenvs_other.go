//go:build !windows

package inventory

// PythonRegistryPaths: PEP 514's registry exists only on Windows.
func PythonRegistryPaths() []string { return nil }
