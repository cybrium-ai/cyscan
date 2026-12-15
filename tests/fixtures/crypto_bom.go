// Fixture for the CBR-CRYPTO-GO-* crypto-BOM pack — classical (quantum-
// vulnerable) key material. Every call is a real inventory target, not a bug.
package main

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	var params dsa.Parameters
	_ = dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256)
}
