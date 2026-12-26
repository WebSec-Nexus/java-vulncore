package com.example.vulnerable;

import org.springframework.web.bind.annotation.*;
import java.io.IOException;

@RestController
@RequestMapping("/cmd")
public class CommandInjectionController {
    @GetMapping("/run")
    public void runCommand(@RequestParam("binary") String binary) throws IOException {
        Runtime.getRuntime().exec("sh -c " + binary); // JAVA-SEC-003 Finding
    }

    @PostMapping("/process")
    public void runProcess(@RequestParam("tool") String tool) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("bash", "-c", tool); // JAVA-SEC-003 Finding
        pb.start();
    }
}
