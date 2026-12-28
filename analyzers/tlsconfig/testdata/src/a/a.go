package a

import "crypto/tls"

var bad = &tls.Config{
	InsecureSkipVerify: true, // want `InsecureSkipVerify`
}

var weakMin = &tls.Config{
	MinVersion: tls.VersionTLS10, // want `MinVersion is below TLS 1.2`
}

var safe = &tls.Config{
	MinVersion:         tls.VersionTLS13,
	InsecureSkipVerify: false,
}

func assignments() {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true // want `InsecureSkipVerify`
	cfg.InsecureSkipVerify = false
	cfg.MinVersion = tls.VersionTLS11 // want `MinVersion is below TLS 1.2`
}
