// VulnerableRC4.java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class VulnerableRC4 {
    public static void main(String[] args) throws Exception {
        String key = "weak_key";
        SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(), "RC4");
        Cipher cipher = Cipher.getInstance("RC4");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        byte[] encrypted = cipher.doFinal("Hello, World!".getBytes());
        System.out.println("RC4 Encrypted: " + new String(encrypted));
    }
}