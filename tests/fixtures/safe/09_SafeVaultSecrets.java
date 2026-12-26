package com.example.safe;

import java.security.KeyStore;
import java.io.InputStream;

public class SafeSecretService {
    private final String apiKey = System.getenv("APP_API_KEY");
    private final String jwtSecret = System.getenv("JWT_SECRET");

    public void loadStoreSafe(InputStream stream, char[] password) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(stream, password); // Injected password
    }
}
