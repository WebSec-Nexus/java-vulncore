package com.example.vulnerable;

import javax.crypto.Cipher;
import java.security.MessageDigest;
import java.util.Random;

public class WeakCryptoService {
    public void encryptData() throws Exception {
        Cipher desCipher = Cipher.getInstance("DES/CBC/PKCS5Padding"); // JAVA-SEC-010 Finding
        Cipher ecbCipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // JAVA-SEC-010 Finding
    }

    public void hashPassword() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5"); // JAVA-SEC-010 Finding
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1"); // JAVA-SEC-010 Finding
    }

    public int generateToken() {
        Random rng = new Random(); // JAVA-SEC-010 Finding
        return rng.nextInt();
    }
}
