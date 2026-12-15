package m
import (
    "crypto/des"
    "crypto/rc4"
    "crypto/elliptic"
    "github.com/cloudflare/circl/kem/mlkem"          // PQC +1
    "github.com/open-quantum-safe/liboqs-go/oqs"     // PQC +1
    "fmt"
)
func f(k []byte) {
    des.NewCipher(k)              // weak cipher +1
    rc4.NewCipher(k)             // weak cipher +1
    des.NewTripleDESCipher(k)    // weak cipher +1
    _ = elliptic.P256()          // classical curve +1
    _ = elliptic.P384()          // classical curve +1
    // des.NewCipher mlkem elliptic.P256 in a comment must not fire
    _ = fmt.Sprintf("des rc4 mlkem")
}
