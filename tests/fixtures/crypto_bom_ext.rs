use pqcrypto_mlkem::mlkem768;        // PQC +2 (path + name)
use pqcrypto_dilithium::dilithium2;  // PQC +2
// pqcrypto kyber mlkem in a comment must not fire
fn note() -> &'static str { "pqcrypto_mlkem dilithium" }
