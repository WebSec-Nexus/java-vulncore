package com.example.safe;

import javax.crypto.Cipher;
import java.security.MessageDigest;
import java.security.SecureRandom;

public class SafeCryptoService {
    public void encryptSafe() throws Exception {
        Cipher gcmCipher = Cipher.getInstance("AES/GCM/NoPadding"); // Safe authenticated cipher
    }

    public void hashSafe() throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256"); // Strong hash
    }

    public byte[] generateSecureToken() {
        SecureRandom rng = new SecureRandom(); // Cryptographically secure PRNG
        byte[] token = new byte[32];
        rng.nextBytes(token);
        return token;
    }
}
