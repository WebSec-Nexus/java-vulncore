package com.example.vulnerable;

import java.net.URL;
import java.net.HttpURLConnection;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
@RequestMapping("/ssrf")
public class SsrfController {
    private RestTemplate restTemplate = new RestTemplate();

    @GetMapping("/fetch")
    public void fetchUrl(@RequestParam("target") String target) throws Exception {
        URL url = new URL(target); // JAVA-SEC-006 Finding
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.connect();
    }

    @GetMapping("/rest")
    public String restFetch(@RequestParam("endpoint") String endpoint) {
        return restTemplate.getForObject(endpoint, String.class); // JAVA-SEC-006 Finding
    }
}
