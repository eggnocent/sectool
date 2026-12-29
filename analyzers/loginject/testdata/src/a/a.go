package a

import (
	"fmt"
	"html"
	stdlog "log"
	"log/slog"
	"net/http"
	"os"
	"strconv"
)

func standardLog(r *http.Request) {
	stdlog.Printf("user=%s", r.FormValue("user")) // want `log.Printf writes untrusted input to logs`
	stdlog.Println(r.URL.Path)                    // want `log.Println writes untrusted input to logs`
	stdlog.Output(2, r.FormValue("user"))         // want `log.Output writes untrusted input to logs`
	stdlog.Printf("user=%q", strconv.Quote(r.FormValue("user")))
	stdlog.Printf("static")
}

func logger(r *http.Request) {
	logger := stdlog.New(os.Stderr, "", stdlog.LstdFlags)
	logger.Printf("user=%s", r.FormValue("user"))             // want `log.Logger.Printf writes untrusted input to logs`
	logger.Print(r.FormValue("user"))                         // want `log.Logger.Print writes untrusted input to logs`
	logger.Output(2, r.FormValue("user"))                     // want `log.Logger.Output writes untrusted input to logs`
	fmt.Fprintln(logger.Writer(), r.FormValue("user"))        // want `fmt.Fprintln writes untrusted input to a log writer`
	_, _ = logger.Writer().Write([]byte(r.FormValue("user"))) // want `log writer output is built from untrusted input`
	logger.Printf("static")
}

func structuredLog(r *http.Request) {
	slog.Info("login", "user", r.FormValue("user"))                                    // want `slog.Info writes untrusted input to logs`
	slog.ErrorContext(r.Context(), "fail", slog.String("user", r.FormValue("user")))   // want `slog.ErrorContext writes untrusted input to logs`
	slog.Warn("request", slog.Group("user", slog.String("name", r.FormValue("user")))) // want `slog.Warn writes untrusted input to logs`
	logger := slog.Default()
	logger.Warn("login", "user", r.FormValue("user")) // want `slog.Logger.Warn writes untrusted input to logs`
	slog.Info("static")
}

func sanitized(r *http.Request) {
	slog.Info("login", "user", strconv.Quote(r.FormValue("user")))
	stdlog.Printf("user=%s", strconv.Quote(r.FormValue("user")))
	// HTML escaping does not neutralize log line breaks.
	stdlog.Printf("user=%s", html.EscapeString(r.FormValue("user"))) // want `log.Printf writes untrusted input to logs`
}

func suppressed(r *http.Request) {
	// sectool:ignore CWE-117 -- reviewed: user is a fixed enum
	stdlog.Printf("user=%s", r.FormValue("user"))
	stdlog.Printf("user=%s", r.FormValue("user")) // sectool:ignore CWE-117 -- reviewed
}
