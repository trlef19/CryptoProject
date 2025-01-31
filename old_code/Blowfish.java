import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import java.security.SecureRandom;

public class BlowfishExample {
    public static void main(String[] args) throws Exception {
        String plaintext = "Hello, AES-256!";
        SecureRandom random = new SecureRandom();

        // Generate key and IV
        KeyGenerator keyGen = KeyGenerator.getInstance("AES-256");
        keyGen.init(128); // Key size: 128-bit
        SecretKey key = keyGen.generateKey();
        byte[] ivBytes = new byte[8];
        random.nextBytes(ivBytes);
        IvParameterSpec iv = new IvParameterSpec(ivBytes);

        // Encrypt
        Cipher cipher = Cipher.getInstance("AES-256/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

        // Decrypt
        cipher.init(Cipher.DECRYPT_MODE, key, iv);
        byte[] decrypted = cipher.doFinal(ciphertext);
        System.out.println("Decrypted: " + new String(decrypted));
    }
}