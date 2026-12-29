package a

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"os"
)

func bad(data []byte) {
	_ = md5.Sum(data)                               // want `md5`
	_ = sha1.Sum(data)                              // want `sha1`
	_ = sha1.New()                                  // want `sha1`
	_, _ = des.NewCipher(make([]byte, 8))           // want `DES`
	_, _ = des.NewTripleDESCipher(make([]byte, 24)) // want `3DES`
	_, _ = rc4.NewCipher(make([]byte, 16))          // want `RC4`
}

func good(data []byte) {
	_ = sha256.Sum256(data)
}

func rsaEncryption(pub *rsa.PublicKey, priv *rsa.PrivateKey, ciphertext, key, msg []byte) {
	_, _ = rsa.EncryptPKCS1v15(rand.Reader, pub, msg)                     // want `EncryptPKCS1v15 uses unsafe PKCS #1 v1.5 padding`
	_, _ = rsa.DecryptPKCS1v15(rand.Reader, priv, ciphertext)             // want `DecryptPKCS1v15 uses unsafe PKCS #1 v1.5 padding`
	_ = rsa.DecryptPKCS1v15SessionKey(rand.Reader, priv, ciphertext, key) // want `DecryptPKCS1v15SessionKey uses unsafe PKCS #1 v1.5 padding`
}

func rsaSafe(pub *rsa.PublicKey, priv *rsa.PrivateKey, ciphertext, msg []byte) {
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	_, _ = rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ciphertext, nil)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, 0, msg)
	if err == nil {
		_ = rsa.VerifyPKCS1v15(pub, 0, msg, sig)
	}
}

func legacyTLS() {
	_ = tls.VersionSSL30                          // want `VersionSSL30 enables SSL 3.0`
	_ = tls.VersionTLS10                          // want `VersionTLS10 enables legacy TLS 1.0`
	_ = tls.VersionTLS11                          // want `VersionTLS11 enables legacy TLS 1.1`
	_ = tls.TLS_RSA_WITH_RC4_128_SHA              // want `TLS_RSA_WITH_RC4_128_SHA is an insecure TLS cipher suite`
	_ = tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA         // want `TLS_RSA_WITH_3DES_EDE_CBC_SHA is an insecure TLS cipher suite`
	_ = tls.TLS_RSA_WITH_AES_128_GCM_SHA256       // want `TLS_RSA_WITH_AES_128_GCM_SHA256 is an insecure TLS cipher suite`
	_ = tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 // want `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 is an insecure TLS cipher suite`
}

func safeTLS() {
	_ = tls.VersionTLS12
	_ = tls.VersionTLS13
	_ = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	_ = tls.TLS_AES_128_GCM_SHA256
}

func godebugEnv() {
	_ = os.Setenv("GODEBUG", "tlsrsakex=1")             // want `GODEBUG setting tlsrsakex=1 re-enables insecure legacy TLS behavior`
	_ = os.Setenv("GODEBUG", "tls10server=0,tls3des=1") // want `GODEBUG setting tls3des=1 re-enables insecure legacy TLS behavior`
	_ = os.Setenv("GODEBUG", "GODEBUG=tlsunsafeekm=1")  // want `GODEBUG setting tlsunsafeekm=1 re-enables insecure legacy TLS behavior`
	_ = os.Setenv("GODEBUG", "tlsrsakex=0,tls3des=0")
	_ = os.Setenv("GODEBUG", "x509keypairleaf=1")
	_ = os.Setenv("GODEBUG", "asyncpreemptoff=1")
	_ = "tls10server"
}
