package com.example.safe;

import java.net.URL;
import java.net.HttpURLConnection;
import java.util.Set;

public class SafeSsrfService {
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com", "service.internal");

    public void fetchSafe(String target) throws Exception {
        URL url = new URL(target);
        if (ALLOWED_HOSTS.contains(url.getHost())) {
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.connect();
        }
    }
}
