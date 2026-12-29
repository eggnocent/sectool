package a

import (
	crand "crypto/rand"
	"fmt"
	mathrand "math/rand"
	randv2 "math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

func generateIDs() {
	token := mathrand.Intn(1000000)                  // want `math/rand is not cryptographically secure`
	sessionID := fmt.Sprintf("%d", mathrand.Int63()) // want `math/rand is not cryptographically secure`
	csrfToken := mathrand.Uint64()                   // want `math/rand is not cryptographically secure`
	otp := randv2.IntN(1000000)                      // want `math/rand/v2 is not cryptographically secure`
	_, _, _, _ = token, sessionID, csrfToken, otp
}

func generateSessionToken() string {
	return fmt.Sprint(mathrand.Int()) // want `math/rand is not cryptographically secure`
}

func randomRetryDelay() time.Duration {
	return time.Duration(mathrand.Intn(100)) * time.Millisecond
}

func jitter(n int) int {
	return mathrand.Intn(n)
}

func shuffleLines(lines []string) {
	mathrand.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
}

type login struct {
	Token string
	User  string
}

func issueLogin() login {
	var l login
	l.Token = fmt.Sprint(mathrand.Int()) // want `math/rand is not cryptographically secure`
	l.User = fmt.Sprint(mathrand.Int())
	return l
}

func makeSessionKey() []byte {
	key := make([]byte, 32)
	mathrand.Read(key) // want `math/rand is not cryptographically secure`
	return key
}

func makeBuffer() []byte {
	buf := make([]byte, 32)
	mathrand.Read(buf)
	return buf
}

func issueCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:  "session",
		Value: strconv.Itoa(mathrand.Int()), // want `math/rand is not cryptographically secure`
	})
	http.SetCookie(w, &http.Cookie{
		Name:  "theme",
		Value: strconv.Itoa(mathrand.Int()),
	})
}

func setPassword(pw string) {}

func resetPassword() {
	setPassword(fmt.Sprint(mathrand.Int())) // want `math/rand is not cryptographically secure`
}

func secureToken() string {
	return crand.Text()
}

func suppressed() {
	// sectool:ignore CWE-338 -- reviewed: deterministic test token
	_ = mathrand.Int()
}
