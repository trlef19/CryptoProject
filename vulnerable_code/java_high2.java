// VulnerableSHA1.java
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class VulnerableSHA1 {
    public static void main(String[] args) throws NoSuchAlgorithmException {
        String password = "my_password";
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] hash = md.digest(password.getBytes());
        System.out.println("SHA-1 Hash: " + bytesToHex(hash));
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02x", b));
        }
        return result.toString();
    }
}