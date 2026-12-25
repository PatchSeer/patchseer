// Package legacy holds the program's old names, from before it was called PatchSeer (sharing
// design §3.1, §3.8). It is the only program code allowed to contain them (the old-name guard in
// cmd/patchseer enforces that), and it imports nothing from the project, so any package may use it.
package legacy

const (
	// Folder is the old data folder's name under %LOCALAPPDATA%.
	Folder = "threat-forge"
	// ExeName is the old program file, in Folder\bin.
	ExeName = "threat-forge.exe"
	// TaskName is the old scheduled task.
	TaskName = "ThreatForge"
	// PushVariable is the old push-address variable, still read when the new one is empty.
	PushVariable = "THREAT_FORGE_PUSH_URL"
	// SettingsSchema is the old settings.json schema.
	SettingsSchema = "threat-forge-settings@1"
	// WingetPrefix is the old winget temp-folder prefix, still swept.
	WingetPrefix = "threat-forge-winget-"
)
