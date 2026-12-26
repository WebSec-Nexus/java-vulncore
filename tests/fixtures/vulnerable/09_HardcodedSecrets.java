package com.example.vulnerable;

import java.security.KeyStore;
import java.io.InputStream;

public class SecretHolderService {
    private String apiKey = "AKIA1234567890ABCDEF"; // JAVA-SEC-009 Finding
    private String jwtSecret = "super-secret-jwt-signing-key-12345"; // JAVA-SEC-009 Finding

    public void loadStore(InputStream stream) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(stream, "changeit-master-password".toCharArray()); // JAVA-SEC-009 Finding
    }
}
