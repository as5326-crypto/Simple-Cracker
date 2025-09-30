import java.security.MessageDigest;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.math.BigInteger;

public class Main {

    // Convert byte array to hexadecimal string
   /* public static String toHex(byte[] bytes) {
        BigInteger bi = new BigInteger(1, bytes);
        return bi.toString(16);
    }

    */

    public static String toHex(byte[] bytes)
    {
        BigInteger bi = new BigInteger(1, bytes);
        return String.format("%0" + (bytes.length << 1) + "X", bi);
    }

    // Compute MD5 hash of a string and return it as a hexadecimal string
    public static String computeMD5Hash(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] hashBytes = md.digest(input.getBytes("UTF-8"));
        return toHex(hashBytes);
    }

    // Process the shadow file and dictionary file
    public static void checkPasswords() {
        try (BufferedReader shadowReader = new BufferedReader(new FileReader("shadow-simple.txt"));
             BufferedReader dictReader = new BufferedReader(new FileReader("common-passwords.txt"))) {

            String shadowLine;
            // Read each line of the shadow file
            while ((shadowLine = shadowReader.readLine()) != null) {
                // Skip empty lines
                if (shadowLine.trim().isEmpty()) continue;

                // Parse shadow file line: username:salt:hash
                String[] parts = shadowLine.split(":");
                if (parts.length != 3) {
                    continue; // Skip invalid entries
                }

                String username = parts[0];
                String salt = parts[1];
                String storedHash = parts[2].toLowerCase(); // Ensure case consistency

                // Check salt length (8 characters as specified)
                if (salt.length() != 8) {
                    continue; // Skip invalid salt
                }

                // Reset dictionary reader to start
                dictReader.mark(1000000); // Adjust size if needed
                String password;

                // Try each password in the dictionary
                while ((password = dictReader.readLine()) != null) {
                    password = password.trim();
                    if (password.isEmpty()) continue;

                    // Compute hash of salt + password
                    String input = salt + password;
                    String computedHash = computeMD5Hash(input);

                    // Compare hashes and output if matched
                    if (computedHash.equals(storedHash)) {
                        System.out.println(username + ":" + password);
                        break;
                    }
                }

                // Reset dictionary reader for the next user
                dictReader.reset();
            }

        } catch (IOException e) {
            System.err.println("Error reading file: " + e.getMessage());
        } catch (Exception e) {
            System.err.println("Error computing hash: " + e.getMessage());
        }
    }

    public static void main(String[] args) {
        checkPasswords();
    }
}