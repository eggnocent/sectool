package a

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
)

func leaks(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("token") != "secret" {
		http.Error(w, "forbidden", http.StatusForbidden) // want `http.Error response is not followed by return`
	}
	w.Write([]byte("sensitive data"))
}

func fallsThroughToHelper(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed) // want `http.Error response is not followed by return`
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

func doubleError(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("a") == "" {
		http.Error(w, "bad", http.StatusBadRequest) // want `http.Error response is not followed by return`
	}
	if r.FormValue("b") == "" {
		http.Error(w, "bad", http.StatusBadRequest)
	}
}

func register(mux *http.ServeMux) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("token") == "" {
			http.Error(w, "bad", http.StatusBadRequest) // want `http.Error response is not followed by return`
		}
		fmt.Fprintln(w, "ok")
	})
}

func safeReturn(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fmt.Fprintln(w, "ok")
}

func safeCleanupReturn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		os.Remove("tmpfile")
		return
	}
	w.Write([]byte("ok"))
}

func safeEnd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func errorHelper(w http.ResponseWriter) {
	http.Error(w, "nope", http.StatusForbidden)
}

func safeHelperCaller(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		errorHelper(w)
		return
	}
	w.Write([]byte("ok"))
}

func safePanic(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("x") == "" {
		http.Error(w, "bad", http.StatusBadRequest)
		panic("stop")
	}
	w.Write([]byte("ok"))
}

func safeExit(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("x") == "" {
		http.Error(w, "bad", http.StatusBadRequest)
		os.Exit(1)
	}
	w.Write([]byte("ok"))
}

var globalW http.ResponseWriter

func packageVar() {
	http.Error(globalW, "bad", http.StatusBadRequest)
	fmt.Fprintln(globalW, "ok")
}

func suppressed(w http.ResponseWriter, r *http.Request) {
	// sectool:ignore CWE-755 -- reviewed: intentional fallthrough
	http.Error(w, "bad", http.StatusBadRequest)
	w.Write([]byte("ok"))

	http.Error(w, "bad", http.StatusBadRequest) // sectool:ignore CWE-755 -- reviewed
	w.Write([]byte("ok"))
}
