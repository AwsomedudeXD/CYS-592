// Client.java
// The chat program each user runs.
//
// Steps:
//   1. Connect to the server and send our name.
//   2. When the server tells us who the other user is, run the key exchange:
//      send our Diffie-Hellman public value, signed with our RSA key.
//   3. When we get the other user's signed DH value, check the signature and
//      compute the shared secret. Turn it into an AES key and an HMAC key.
//   4. Every message is signed (RSA), encrypted (AES-128-CTR), and given an
//      HMAC tag before being sent. Received messages are checked in reverse.
//
// Run: java Client <serverIP> <port> <yourName>

import java.io.BufferedReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Scanner;

public class Client {

    // Our own keys
    private static String myName;
    private static DiffieHellman dh;
    private static RSASignature rsa;

    // user info, collected during the key exchange.
    // volatile because two threads (keyboard + network) read these.
    private static volatile String peerName;
    private static volatile PublicKey peerRsaKey;
    private static volatile byte[] aesKey;
    private static volatile byte[] hmacKey;
    private static volatile boolean secure = false; // true once keys are ready

    // Message counters to stop replay attacks. Each message sent adds to the next number.
    private static long sendCounter = 0;
    private static long lastReceivedCounter = 0;

    private static PrintWriter out;

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.out.println("Usage: java Client <serverIP> <port> <yourName>");
            return;
        }
        String host = args[0];
        int port = Integer.parseInt(args[1]);
        myName = args[2];

        //Generate fresh keys for this session
        System.out.println("Generating keys...");
        dh = new DiffieHellman();
        rsa = new RSASignature();
        System.out.println("Your RSA fingerprint: " + RSASignature.fingerprint(rsa.getPublicKey()));

        Socket socket = new Socket(host, port);
        BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
        out = new PrintWriter(socket.getOutputStream(), true);
        out.println("NAME|" + myName);

        //Start a thread that listens for messages from the server
        Thread listener = new Thread(() -> listen(in));
        listener.setDaemon(true);
        listener.start();

        // Main thread reads what the user types
        Scanner keyboard = new Scanner(System.in);
        while (keyboard.hasNextLine()) {
            String text = keyboard.nextLine().trim();
            if (text.equals("/quit")) {
                break;
            }
            if (text.isEmpty()) {
                continue;
            }
            if (!secure) {
                System.out.println("Not connected securely yet, please wait.");
                continue;
            }
            sendMessage(text);
        }
        socket.close();
        System.exit(0);
    }

    //Network listener

    private static void listen(BufferedReader in) {
        try {
            String line;
            while ((line = in.readLine()) != null) {
                // Messages look like TYPE|part1|part2|...
                String[] parts = line.split("\\|");
                String type = parts[0];

                try {
                    if (type.equals("WAIT")) {
                        System.out.println("[server] " + parts[1]);
                    } else if (type.equals("PEER")) {
                        peerName = parts[1];
                        System.out.println("[server] Paired with " + peerName + ". Starting key exchange...");
                        sendKeyExchange();
                    } else if (type.equals("KEY")) {
                        receiveKeyExchange(parts);
                    } else if (type.equals("MSG")) {
                        receiveMessage(parts);
                    } else if (type.equals("BYE")) {
                        System.out.println("[server] " + parts[1]);
                        System.exit(0);
                    }
                } catch (Exception e) {
                    // Any failed check ends up here and discarded
                    System.out.println("[SECURITY] Rejected a message: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.out.println("Lost connection to server.");
        }
        System.exit(0);
    }

    //Key exchange
    //Send: KEY|dhPublic|rsaPublic|signature
    //The signature includes names and both public keys, so nobody can
    //swap in their own DH value or replay this to a different user.
    private static void sendKeyExchange() throws Exception {
        String dhPub = CryptoUtils.toB64(dh.getPublicKey().toByteArray());
        String rsaPub = CryptoUtils.toB64(rsa.getPublicKey().getEncoded());

        String signedText = "KEY|" + myName + "|" + peerName + "|" + dhPub + "|" + rsaPub;
        String signature = CryptoUtils.toB64(rsa.sign(signedText));

        out.println("KEY|" + dhPub + "|" + rsaPub + "|" + signature);
    }

    private static void receiveKeyExchange(String[] parts) throws Exception {
        String dhPub = parts[1];
        String rsaPub = parts[2];
        byte[] signature = CryptoUtils.fromB64(parts[3]);

        // Checks the signature. The other user signed with THEIR name first.
        PublicKey theirRsaKey = RSASignature.publicKeyFromBytes(CryptoUtils.fromB64(rsaPub));
        String signedText = "KEY|" + peerName + "|" + myName + "|" + dhPub + "|" + rsaPub;
        if (!RSASignature.verify(theirRsaKey, signedText, signature)) {
            throw new Exception("Key exchange signature is invalid, possible man-in-the-middle!");
        }

        //If Signature is good, compute the shared secret and our two keys
        BigInteger theirDh = new BigInteger(1, CryptoUtils.fromB64(dhPub));
        BigInteger sharedSecret = dh.computeSharedSecret(theirDh);
        aesKey = CryptoUtils.CreateAesKey(sharedSecret);
        hmacKey = CryptoUtils.CreateHmacKey(sharedSecret);
        peerRsaKey = theirRsaKey;
        secure = true;

        System.out.println("==================================================");
        System.out.println(" Secure connection with " + peerName + " established");
        System.out.println(" AES-128-CTR + HMAC-SHA256 + RSA signatures");
        System.out.println(" " + peerName + "'s fingerprint: " + RSASignature.fingerprint(peerRsaKey));
        System.out.println(" Compare fingerprints with " + peerName + " to rule out an attacker.");
        System.out.println(" Type a message and press Enter. Type /quit to exit.");
        System.out.println("==================================================");
    }

    //Sending messages

    //Send: MSG|counter|iv|ciphertext|hmac
    private static synchronized void sendMessage(String text) throws Exception {
        sendCounter++;

        //1. Signs the message for non-repudiation. Includes names and counter so the signature
        //can't be reused for a different message.
        String signedText = "MSG|" + myName + "|" + peerName + "|" + sendCounter + "|" + text;
        String signature = CryptoUtils.toB64(rsa.sign(signedText));

        //2. Encrypts "signature|text" with AES-128-CTR using a new random IV
        byte[] iv = CryptoUtils.newIv();
        String plaintext = signature + "|" + text;
        byte[] ciphertext = CryptoUtils.encrypt(aesKey, iv, plaintext.getBytes(StandardCharsets.UTF_8));

        //3. HMAC with file counter included, IV and ciphertext (encrypt-then-MAC)
        String ivB64 = CryptoUtils.toB64(iv);
        String ctB64 = CryptoUtils.toB64(ciphertext);
        String macData = sendCounter + "|" + ivB64 + "|" + ctB64;
        String tag = CryptoUtils.toB64(CryptoUtils.hmac(hmacKey, macData));

        out.println("MSG|" + sendCounter + "|" + ivB64 + "|" + ctB64 + "|" + tag);
        System.out.println("me: " + text);
    }

    //Receiving messages

    private static void receiveMessage(String[] parts) throws Exception {
        if (!secure) {
            throw new Exception("Got a message before the key exchange finished");
        }
        long counter = Long.parseLong(parts[1]);
        String ivB64 = parts[2];
        String ctB64 = parts[3];
        byte[] tag = CryptoUtils.fromB64(parts[4]);

        //1. Checks the HMAC first for change. If the message was changed at all stop.
        String macData = counter + "|" + ivB64 + "|" + ctB64;
        if (!CryptoUtils.checkHmac(hmacKey, macData, tag)) {
            throw new Exception("HMAC check failed, message was tampered with");
        }

        //2. Check the counter for continued sequence
        if (counter <= lastReceivedCounter) {
            throw new Exception("Old message number " + counter + ", possible replay attack");
        }
        lastReceivedCounter = counter;

        //3. Decrypt
        byte[] plainBytes = CryptoUtils.decrypt(aesKey, CryptoUtils.fromB64(ivB64), CryptoUtils.fromB64(ctB64));
        String plaintext = new String(plainBytes, StandardCharsets.UTF_8);

        //The plaintext is "signature|text". Split only on the first |
        //because the text itself might contain | characters.
        String[] pieces = plaintext.split("\\|", 2);
        byte[] signature = CryptoUtils.fromB64(pieces[0]);
        String text = pieces[1];

        //4. Check the RSA signature to prove the other user really wrote it
        String signedText = "MSG|" + peerName + "|" + myName + "|" + counter + "|" + text;
        if (!RSASignature.verify(peerRsaKey, signedText, signature)) {
            throw new Exception("RSA signature check failed, sender can't be proven");
        }

        System.out.println(peerName + ": " + text + "   [HMAC ok, signature ok]");
        saveEvidence(counter, text, signature);
    }

    //Saves each verified message with its signature and the sender's public key.
    //Anyone can check this file later with VerifyLog, without needing any
    //secret keys. That is what gives us non-repudiation.
    private static void saveEvidence(long counter, String text, byte[] signature) {
        String line = peerName + "|" + myName + "|" + counter + "|"
                + CryptoUtils.toB64(text.getBytes(StandardCharsets.UTF_8)) + "|"
                + CryptoUtils.toB64(signature) + "|"
                + CryptoUtils.toB64(peerRsaKey.getEncoded());
        try (FileWriter fw = new FileWriter(myName + "_evidence.log", true)) { // true = append
            fw.write(line + System.lineSeparator());
        } catch (IOException e) {
            System.out.println("Could not write evidence log: " + e.getMessage());
        }
    }
}
