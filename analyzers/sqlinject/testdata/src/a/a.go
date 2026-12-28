package a

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"example.com/query"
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

type userInput struct {
	Name string
}

func ginBindHandler(c *gin.Context, db *sql.DB) {
	var in userInput
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'") // want `SQL query is built from untrusted input`
}

func jsonDecodeHandler(r *http.Request, db *sql.DB) {
	var in userInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'") // want `SQL query is built from untrusted input`
}

func trustedConfig(db *sql.DB) {
	var in userInput
	_ = json.Unmarshal([]byte(`{"Name":"admin"}`), &in)
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'")
}

func queryFor(r *http.Request) string {
	return "SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'"
}

func wrapperQuery(r *http.Request) string {
	return queryFor(r)
}

func useReturnedQuery(r *http.Request, db *sql.DB) {
	db.Query(queryFor(r))     // want `SQL query is built from untrusted input`
	db.Query(wrapperQuery(r)) // want `SQL query is built from untrusted input`
}

func constantQuery() string {
	return "SELECT 1"
}

func useConstantQuery(db *sql.DB) {
	db.Query(constantQuery())
}

func splitQuery(r *http.Request) (string, string) {
	return "SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'", "SELECT 1"
}

func useMultiResult(r *http.Request, db *sql.DB) {
	q, safe := splitQuery(r)
	if safe == "" {
		return
	}
	db.Query(q) // want `SQL query is built from untrusted input`
	db.Query(safe)
}

func splitQueryReversed(r *http.Request) (string, string) {
	return "SELECT 1", "SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'"
}

func useReversedMultiResult(r *http.Request, db *sql.DB) {
	safe, q := splitQueryReversed(r)
	db.Query(safe)
	db.Query(q) // want `SQL query is built from untrusted input`
}

func forwardQuery(r *http.Request) (string, error) {
	return queryFor(r), nil
}

func useForwardedQuery(r *http.Request, db *sql.DB) {
	q, err := forwardQuery(r)
	if err != nil {
		return
	}
	db.Query(q) // want `SQL query is built from untrusted input`
}

func recursiveQuery(r *http.Request, depth int) string {
	if depth > 0 {
		return recursiveQuery(r, depth-1)
	}
	return "SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'"
}

func useRecursiveQuery(r *http.Request, db *sql.DB) {
	db.Query(recursiveQuery(r, 2)) // want `SQL query is built from untrusted input`
}

type queryBuilder struct{ prefix string }

func (q queryBuilder) query(r *http.Request) string {
	return q.prefix + r.FormValue("name")
}

func (q queryBuilder) findByRequest(r *http.Request, db *sql.DB) {
	db.Query(q.query(r)) // want `SQL query is built from untrusted input`
}

func notSQLSanitizers(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")
	db.Query("SELECT * FROM users WHERE name = '" + filepath.Base(name) + "'")     // want `SQL query is built from untrusted input`
	db.Query("SELECT * FROM users WHERE name = '" + html.EscapeString(name) + "'") // want `SQL query is built from untrusted input`
}

func suppressed(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")

	// sectool:ignore CWE-89 -- reviewed: value is allowlisted
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")

	db.Query("SELECT * FROM users WHERE name = '" + name + "'") // sectool:ignore CWE-89 -- reviewed

	// sectool:ignore CWE-614 -- wrong CWE, must still report
	db.Query("SELECT * FROM users WHERE name = '" + name + "'") // want `SQL query is built from untrusted input`
}

func crossPackage(r *http.Request, db *sql.DB) {
	db.Query(query.Value(r)) // want `SQL query is built from untrusted input`
}

func guardedAllowlist(r *http.Request, db *sql.DB) {
	name := r.FormValue("name")
	if name != "safe" {
		return
	}
	db.Query("SELECT * FROM t WHERE name = '" + name + "'")
}
