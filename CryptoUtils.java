//CryptoUtils.java
//Symmetric crypto helpers used once the shared secret is known:
//   -turning the Diffie-Hellman secret into keys (SHA-256)
//   -encrypting/decrypting with AES-128 in CTR mode (a stream cipher)
//   -creating/checking HMAC-SHA256 tags (message integrity)

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoUtils {

    // ---------------- Key Creation ----------------

    //This will hash the secret with SHA256 to get evenly random bytes of the right size.
    //The DH shared secret is a 2048-bit number, AES128 needs a 16-byte key.
    //Add a different label ("AES" or "HMAC") before hashing so the two keys
    //come out completely different.
    public static byte[] CreateAesKey(BigInteger sharedSecret) throws Exception {
        byte[] hash = sha256("AES", sharedSecret.toByteArray());
        return Arrays.copyOf(hash, 16); //first 16 bytes = 128-bit AES key
    }

    public static byte[] CreateHmacKey(BigInteger sharedSecret) throws Exception {
        return sha256("HMAC", sharedSecret.toByteArray()); //full 32 bytes
    }

    private static byte[] sha256(String label, byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(label.getBytes(StandardCharsets.UTF_8));
        digest.update(data);
        return digest.digest();
    }

    // ---------------- AES-128 stream cipher ----------------

    //AES is not normally a stream cipher, but can be in CTR mode: AES encrypts a counter
    //to make a keystream, and the keystream is XORed with the message.
    //The Initialization Vector(IV) must never repeat with the same key, so
    //a new random 16-byte IV is used for every message.
    public static byte[] newIv() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return cipher.doFinal(plaintext);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] ciphertext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return cipher.doFinal(ciphertext);
    }

    //HMAC-SHA256

    //HMAC is a hash mixed with a secret key, proving integrity for hashed contents
    public static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    //Compare HMACs with MessageDigest.isEqual instead of Arrays.equals.
    //isEqual takes the same time no matter where the bytes differ, so an
    //attacker can't learn the correct tag by timing how fast we reject guesses.
    public static boolean checkHmac(byte[] key, String data, byte[] receivedTag) throws Exception {
        return MessageDigest.isEqual(hmac(key, data), receivedTag);
    }

    //Base64 Converters

    //Network messages are text, so binary data gets converted to and back from Base64
    public static String toB64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    public static byte[] fromB64(String text) {
        return Base64.getDecoder().decode(text);
    }
}