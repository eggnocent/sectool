package a

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{ // want `Secure` `HttpOnly` `SameSite`
		Name:  "session",
		Value: "abc",
	})

	http.SetCookie(w, &http.Cookie{ // want `Secure` `HttpOnly`
		Name:     "session",
		Value:    "abc",
		SameSite: http.SameSiteLaxMode,
	})

	http.SetCookie(w, &http.Cookie{ // want `Secure` `SameSite=None requires Secure`
		Name:     "session",
		Value:    "abc",
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	})

	http.SetCookie(w, &http.Cookie{ // want `Secure set to false`
		Name:     "session",
		Value:    "abc",
		Secure:   false,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	http.SetCookie(w, &http.Cookie{ // want `default SameSite`
		Name:     "session",
		Value:    "abc",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteDefaultMode,
	})

	// Non-constant values are assumed safe.
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "abc",
		Secure:   r.TLS != nil,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "abc",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}
