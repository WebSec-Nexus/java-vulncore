package com.example.safe;

import java.io.IOException;

public class SafeCommandService {
    public void runFixedCommand() throws IOException {
        String[] cmd = new String[]{"/usr/bin/uptime"};
        Runtime.getRuntime().exec(cmd); // Constant command array
    }

    public void runSafeProcess() throws IOException {
        ProcessBuilder pb = new ProcessBuilder("/usr/bin/git", "status"); // Static arguments
        pb.start();
    }
}
