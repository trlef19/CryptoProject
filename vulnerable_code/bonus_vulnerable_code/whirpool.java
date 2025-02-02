import org.bouncycastle.crypto.digests.WhirlpoolDigest;
import java.nio.charset.StandardCharsets;

public class WhirlpoolExample {

    public static void main(String[] args) {
        String data = "Sensitive data to be hashed";

        // Δημιουργία του αντικειμένου WhirlpoolDigest
        WhirlpoolDigest whirlpool = new WhirlpoolDigest();
        
        // Υπολογισμός του hash
        byte[] input = data.getBytes(StandardCharsets.UTF_8);
        whirlpool.update(input, 0, input.length);
        
        byte[] result = new byte[whirlpool.getDigestSize()];
        whirlpool.doFinal(result, 0);
        
        // Εκτύπωση του αποτελέσματος ως Hexadecimal
        System.out.println("Whirlpool Hash: " + bytesToHex(result));
    }

    // Συνάρτηση για μετατροπή των bytes σε Hexadecimal μορφή
    private static String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            hexString.append(String.format("%02x", b));
        }
        return hexString.toString();
    }
}
