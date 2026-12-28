package a

import (
	"net/http"
	"os/exec"
	"path/filepath"
)

func shell(r *http.Request) {
	name := r.FormValue("name")
	exec.Command("sh", "-c", "echo "+name)                                  // want `shell command is built from untrusted input`
	exec.CommandContext(r.Context(), "/bin/bash", "-c", r.FormValue("cmd")) // want `shell command is built from untrusted input`
	exec.Command(r.FormValue("prog"))                                       // want `command executable is derived from untrusted input`
	exec.Command(name + " arg")                                             // want `command executable is derived from untrusted input`
}

func helper(cmd string) {
	exec.Command(cmd) // want `command executable is derived from untrusted input`
}

func caller(r *http.Request) {
	helper(r.FormValue("cmd"))
}

// Parameters are not untrusted unless a caller in the same package passes
// tainted data.
func unusedHelper(cmd string) {
	exec.Command(cmd)
}

func commandFor(r *http.Request) string {
	return "echo " + r.FormValue("name")
}

func useReturnedCommand(r *http.Request) {
	exec.Command("sh", "-c", commandFor(r)) // want `shell command is built from untrusted input`
	exec.Command(commandFor(r))             // want `command executable is derived from untrusted input`
}

func constantCommand() string {
	return "echo ok"
}

func useConstantCommand() {
	exec.Command("sh", "-c", constantCommand())
}

func notCommandSanitizer(r *http.Request) {
	name := filepath.Base(r.FormValue("name"))
	exec.Command("sh", "-c", "echo "+name) // want `shell command is built from untrusted input`
}

func safe(r *http.Request) {
	name := r.FormValue("name")
	// Passing untrusted arguments to a fixed, non-shell program is not command injection.
	exec.Command("echo", name)
	exec.Command("git", "log", "--author", name)
	_ = r
}

func suppressed(r *http.Request) {
	// sectool:ignore CWE-78 -- reviewed: input is restricted to a fixed set
	exec.Command("sh", "-c", r.FormValue("cmd"))

	exec.Command("sh", "-c", r.FormValue("cmd")) // sectool:ignore CWE-78 -- reviewed
}
