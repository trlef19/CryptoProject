import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.util.Base64;

public class SecureAES {
    public static void main(String[] args) throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256); // Use AES-256 for stronger security
        SecretKey secretKey = keyGen.generateKey();

        String plaintext = "Hello, World!";
        byte[] iv = new byte[12]; // 12 bytes for GCM IV
        SecureRandom.getInstanceStrong().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

        byte[] encrypted = cipher.doFinal(plaintext.getBytes());
        System.out.println("AES-GCM Encrypted: " + Base64.getEncoder().encodeToString(encrypted));
    }
}
