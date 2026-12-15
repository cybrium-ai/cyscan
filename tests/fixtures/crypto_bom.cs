// Crypto-BOM fixture — classical asymmetric key generation (C#).
class CryptoBom {
    void KeyGen() {
        var rsa  = RSA.Create(2048);
        var rsa2 = new RSACryptoServiceProvider();
        var ec   = ECDsa.Create();
        var ec2  = new ECDsaCng();
        var dsa  = DSA.Create();
        var dsa2 = new DSACng();
    }
    // Benign: RSA.Create() in a comment must not fire.
    string note = "we call RSA.Create and new DSACng in docs";
    void Create() {}
    void Benign() { var a = Create(); var b = Helper.Create(); }
}
