package inventory

import (
	"os"
	"os/exec"
)

// Machine is what the configuration readers see of this computer: its environment, its files and
// where a program is installed. Tests pass a fake; RealMachine is the computer itself, whose
// ReadFile never opens a file on a network share (the paths come from environment variables and
// configuration files: Question 57). LookPath only locates a program, to read a file beside it:
// nothing is ever run through it.
type Machine struct {
	Getenv   func(string) string
	Environ  func() []string
	ReadFile func(string) ([]byte, error)
	LookPath func(string) (string, error)
}

func RealMachine() Machine {
	return Machine{Getenv: os.Getenv, Environ: os.Environ, ReadFile: readLocal(os.ReadFile), LookPath: exec.LookPath}
}
