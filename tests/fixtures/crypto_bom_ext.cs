using Org.BouncyCastle.Pqc.Crypto.MLKem;           // PQC +1 (MLKem)
class CryptoBomExt {
    void M() {
        var a = DES.Create();                       // weak cipher +1
        var b = new TripleDESCryptoServiceProvider(); // weak cipher +1
        var c = RC2.Create();                       // weak cipher +1
        var ok = Aes.Create();                      // 0
        // DES.Create() and MLKem in a comment must not fire
    }
}
