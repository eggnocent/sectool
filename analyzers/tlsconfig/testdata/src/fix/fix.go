package fix

import "crypto/tls"

func weak() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10, // want `MinVersion is below TLS 1.2`
	}
}

func weakAssign() {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS11 // want `MinVersion is below TLS 1.2`
}
