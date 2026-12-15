// Fixture for the CBR-CRYPTO-JAVA-* crypto-BOM pack — classical key material.
import java.security.KeyPairGenerator;
import javax.crypto.KeyAgreement;

class CryptoBom {
  void m() throws Exception {
    KeyPairGenerator.getInstance("RSA");
    KeyPairGenerator.getInstance("EC");
    KeyPairGenerator.getInstance("DSA");
    KeyAgreement.getInstance("DH");
  }
}
