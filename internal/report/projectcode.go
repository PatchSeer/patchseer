package report

import "strings"

// A project's update command can run code that came with the project: npm runs its packages' install
// scripts, uv builds it, and a virtual environment's Python is a program inside the folder (R9, 2026-12-25).
// PatchSeer cannot tell a genuine folder from a trap, so the card says it, and the command stays.

// runsProjectCode says whether a command works in, or is started from, a project folder.
func runsProjectCode(command string) bool {
	return strings.HasSuffix(command, "; npm audit fix") || strings.Contains(command, "; uv lock --upgrade-package ") ||
		strings.Contains(command, `\Scripts\python.exe' -m pip `)
}

// ProjectCode is the warning above a card's commands, its bold start apart; "" when none needs it.
func (c card) ProjectCode() string {
	some, commands := false, 0
	for _, s := range c.Steps {
		if s.Command != "" {
			commands++
		}
		some = some || runsProjectCode(s.Command)
	}
	switch {
	case !some:
		return ""
	case commands == 1:
		return "This command runs code from that folder. Do not use it on a project you downloaded and do not know."
	}
	return "A command below that works in a project folder runs code from that folder. Do not use it on a project you downloaded and do not know."
}
