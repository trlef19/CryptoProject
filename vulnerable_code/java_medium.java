// VulnerableRSA512.java
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class VulnerableRSA512 {
    public static void main(String[] args) throws NoSuchAlgorithmException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(512);  // Weak key size
        System.out.println("RSA-512 KeyPair Generated");
    }
}