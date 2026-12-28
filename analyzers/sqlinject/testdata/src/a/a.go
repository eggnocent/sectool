package a

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

func direct(r *http.Request, db *sql.DB) {
	q := "SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'"
	db.Query(q)                     // want `SQL query is built from untrusted input`
	db.QueryContext(r.Context(), q) // want `SQL query is built from untrusted input`

	db.Exec(fmt.Sprintf("DELETE FROM t WHERE id = %s", r.URL.Query().Get("id"))) // want `SQL query is built from untrusted input`

	var b strings.Builder
	b.WriteString("SELECT * FROM t WHERE email = '")
	b.WriteString(r.URL.Path)
	b.WriteString("'")
	db.Query(b.String()) // want `SQL query is built from untrusted input`
}

func parameterized(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")
	db.Query("SELECT * FROM users WHERE name = ?", name)
	db.Exec("DELETE FROM users WHERE name = ?", name)
}

func sanitized(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")
	if strings.Contains(name, "'") {
		return
	}
	// Atoi yields an int; the taint does not flow through the error result.
	n, _ := strconv.Atoi(name)
	db.Query("SELECT * FROM users WHERE id = " + strconv.Itoa(n))
}

func helper(db *sql.DB, query string) {
	db.Query(query) // want `SQL query is built from untrusted input`
}

func caller(r *http.Request, db *sql.DB) {
	helper(db, "SELECT * FROM users WHERE name = '"+r.FormValue("name")+"'")
}

// Parameters are not untrusted unless a caller in the same package passes
// tainted data; this keeps library and CLI helper functions quiet.
func unusedHelper(db *sql.DB, query string) {
	db.Query(query)
}

type store struct{ db *sql.DB }

func (s store) lookup(r *http.Request) {
	s.find("SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'")
}

func (s store) find(query string) {
	s.db.Query(query) // want `SQL query is built from untrusted input`
}

func ginHandler(c *gin.Context, db *sql.DB) {
	db.Query("SELECT * FROM users WHERE name = '" + c.Query("name") + "'") // want `SQL query is built from untrusted input`
	db.Query("SELECT * FROM users WHERE id = " + c.Param("id"))            // want `SQL query is built from untrusted input`
}

func suppressed(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")

	// sectool:ignore CWE-89 -- reviewed: value is allowlisted
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")

	db.Query("SELECT * FROM users WHERE name = '" + name + "'") // sectool:ignore CWE-89 -- reviewed

	// sectool:ignore CWE-614 -- wrong CWE, must still report
	db.Query("SELECT * FROM users WHERE name = '" + name + "'") // want `SQL query is built from untrusted input`
}
