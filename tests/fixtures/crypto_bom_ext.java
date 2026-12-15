import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;   // PQC: pqc + mlkem = +2
class CryptoBomExt {
    void m() throws Exception {
        var c  = javax.crypto.Cipher.getInstance("DES");          // weak cipher +1
        var r  = javax.crypto.Cipher.getInstance("RC4");          // weak cipher +1
        var s  = java.security.Signature.getInstance("SHA1withRSA"); // weak-hash sig +1
        var s2 = java.security.Signature.getInstance("MD5withRSA");  // weak-hash sig +1
        var ok = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); // 0
        // Cipher.getInstance("DES") and Signature.getInstance("MD5withRSA") comment — 0
    }
}
