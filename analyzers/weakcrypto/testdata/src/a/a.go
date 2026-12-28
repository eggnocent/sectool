package a

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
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
