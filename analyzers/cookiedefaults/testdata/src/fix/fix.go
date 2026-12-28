package fix

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{ // want `Secure` `HttpOnly` `SameSite`
		Name:  "session",
		Value: "abc",
	})

	http.SetCookie(w, &http.Cookie{ // want `Secure set to false` `HttpOnly set to false` `SameSite=None requires Secure`
		Name:     "session",
		Value:    "abc",
		Secure:   false,
		HttpOnly: false,
		SameSite: http.SameSiteNoneMode,
	})

	http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"}) // want `Secure` `HttpOnly` `SameSite`

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "abc",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
