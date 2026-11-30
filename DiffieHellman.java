//DiffieHellman.java
//Handles the Diffie-Hellman key exchange so two users can agree on a shared
//secret over an insecure channel for a secure connection.
//Description:
//Both parties knows a big prime p and a generator g.
//Alice picks a secret number a and sends A = g^a mod p
//Bob picks a secret number b and sends B = g^b mod p
//Alice computes B^a mod p, Bob computes A^b mod p
//Both get g^(ab) mod p, which an eavesdropper can't compute from A and B.

import java.math.BigInteger;
import java.security.SecureRandom;

public class DiffieHellman {

    //2048-bit prime from RFC 3526 (Group 14, link to RFC included on Github).
    //This is a well-known public value, so it is safe to hardcode.
    //Using a standard prime, there is no need to generate one (which is slow and I don't want to do).
    private static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
          + "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
          + "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
          + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
          + "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
          + "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
          + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
          + "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);

    //Generator Value for Diffie-Hellman
    private static final BigInteger G = BigInteger.valueOf(2);

    private BigInteger privateKey; //secret number (first or second)
    private BigInteger publicKey;  //g^privateKey mod p, sent to the other user

    public DiffieHellman() {
        //SecureRandom is a cryptographically secure random generator.
        //Regular Random is predictable and should never be used for keys.
        SecureRandom random = new SecureRandom();

        //Picks a random private key between 2 and p-2.
        //Keeps picking until it lands in that range.
        do {
            privateKey = new BigInteger(P.bitLength() - 1, random);
        } while (privateKey.compareTo(BigInteger.TWO) < 0);

        // public key = g^a mod p
        publicKey = G.modPow(privateKey, P);
    }

    public BigInteger getPublicKey() {
        return publicKey;
    }

    //Takes the other user's public value and computes the shared secret.
    public BigInteger computeSharedSecret(BigInteger otherPublicKey) {
        //Safety check: reject simple values(0, 1 or p-1). An attacker could guess and
        //exploit the value to force the "secret" to be something easy.
        BigInteger pMinusOne = P.subtract(BigInteger.ONE);
        if (otherPublicKey.compareTo(BigInteger.ONE) <= 0 || otherPublicKey.compareTo(pMinusOne) >= 0) {
            throw new IllegalArgumentException("Bad Diffie-Hellman public key received");
        }

        //shared secret = (other public key)^(our private key) mod p
        return otherPublicKey.modPow(privateKey, P);
    }
}
