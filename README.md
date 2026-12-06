# Stream Encrypted Communication Tool

Two users agree on a key with Diffie-Hellman, then chat through a relay server.
Messages are encrypted with AES-128 in CTR mode (stream cipher), checked with
HMAC-SHA256, and signed with RSA (SHA256withRSA) for non-repudiation.

## Files
| File | Purpose |
|---|---|
| DiffieHellman.java | DH key exchange with BigInteger (RFC 3526 2048-bit prime, g = 2) |
| CryptoUtils.java | SHA-256 key derivation, AES-128-CTR encrypt/decrypt, HMAC-SHA256, Base64 |
| RSASignature.java | RSA-2048 keys, sign/verify, key fingerprints |
| Server.java | Relay server for exactly two users; forwards lines it cannot read |
| Client.java | Chat client: signed key exchange, sending/receiving protected messages |
| VerifyLog.java | Checks an evidence log using only public keys (non-repudiation) |

## Build and run (CentOS 10)
```bash
sudo dnf install -y java-21-openjdk-devel
javac *.java

# server machine
sudo firewall-cmd --add-port=5000/tcp --permanent && sudo firewall-cmd --reload
java Server 5000

# each user
java Client <serverIP> 5000 alice
java Client <serverIP> 5000 bob

# after chatting
java VerifyLog bob_evidence.log
```

## Message formats (one text line each, binary fields in Base64)
```
NAME|alice                                  client -> server
PEER|bob                                    server -> client (starts key exchange)
KEY|dhPublic|rsaPublic|rsaSignature         client -> client (via server)
MSG|counter|iv|ciphertext|hmac              client -> client (via server)
```
Inside the ciphertext: `rsaSignature|messageText`


AI Disclaimer:

AI was used for brainstorming before planning, research pertaining to the security of using a pre-generated prime number( RFC 3526, Group 14) for key generation, and troubleshooting class listen in Client.java.
