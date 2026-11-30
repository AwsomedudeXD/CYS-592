//Checks every message in an evidence log using only the sender's PUBLIC key.
//No shared secrets are needed, so a third party can run this and confirm who
// sent each message. This demonstrates non-repudiation.

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.List;

public class VerifyLog {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.out.println("Usage: java VerifyLog <name>_evidence.log");
            return;
        }

        List<String> lines = Files.readAllLines(Paths.get(args[0]));
        int valid = 0;
        int invalid = 0;

        for (String line : lines) {
            if (line.isBlank()) {
                continue;
            }
            //Format: sender|receiver|counter|text(base64)|signature(base64)|senderKey(base64)
            String[] f = line.split("\\|");
            String sender = f[0];
            String receiver = f[1];
            String counter = f[2];
            String text = new String(CryptoUtils.fromB64(f[3]), StandardCharsets.UTF_8);
            byte[] signature = CryptoUtils.fromB64(f[4]);
            PublicKey senderKey = RSASignature.publicKeyFromBytes(CryptoUtils.fromB64(f[5]));

            // Rebuild exactly what the sender signed in Client.sendMessage
            String signedText = "MSG|" + sender + "|" + receiver + "|" + counter + "|" + text;
            boolean ok = RSASignature.verify(senderKey, signedText, signature);

            System.out.println((ok ? "VALID   " : "INVALID ") + sender + " -> " + receiver
                    + " #" + counter + " (key " + RSASignature.fingerprint(senderKey) + "): " + text);
            if (ok) valid++; else invalid++;
        }
        System.out.println(valid + " valid, " + invalid + " invalid");
    }
}
