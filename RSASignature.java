// RSASignature.java
// RSA public/private keys used for digital signatures.
//
// Why we need this:
//  1. Diffie-Hellman alone doesn't prove WHO sent the public value. The server
//     could do a separate key exchange with each user and read everything
//     (man-in-the-middle). Signing the DH value with RSA stops that.
//  2. HMAC can't give non-repudiation, because both users know the HMAC key,
//     so either one could have made the tag. Only Alice has her RSA private key,
//     so a valid RSA signature proves Alice wrote the message.

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

public class RSASignature {

    private PrivateKey privateKey; //Used to sign, kept secret
    private PublicKey publicKey;   //Used by other client to verify, shared openly

    public RSASignature() throws Exception {
        //2048-bit RSA is the minimum size used today
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        privateKey = pair.getPrivate();
        publicKey = pair.getPublic();
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    //Sign text with local private key.
    //SHA256withRSA hashes the text with SHA-256, then signs the hash with RSA.
    public byte[] sign(String text) throws Exception {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(privateKey);
        signer.update(text.getBytes(StandardCharsets.UTF_8));
        return signer.sign();
    }

    //Checks a signature using someone's public key. Returns true if valid.
    public static boolean verify(PublicKey key, String text, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update(text.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(signature);
        } catch (Exception e) {
            return false; //broken or fake signatures are invalid by default
        }
    }

    // Rebuilds a PublicKey object from bytes the other user sent
    public static PublicKey publicKeyFromBytes(byte[] bytes) throws Exception {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
    }

    //A "fingerprint" of a public key is the first 8 bytes of the SHA-256 hash.
    //Users can read these to each other (in person or by phone) to make sure they
    //really have each other's key and not an attacker's.
    public static String fingerprint(PublicKey key) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i > 0 && i % 2 == 0) sb.append(':');
            sb.append(String.format("%02X", hash[i]));
        }
        return sb.toString();
    }
}
