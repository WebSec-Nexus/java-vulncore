package com.example.vulnerable;

import java.io.File;
import java.io.FileInputStream;
import java.util.zip.ZipEntry;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/files")
public class PathTraversalController {
    @GetMapping("/read")
    public void readFile(@RequestParam("filename") String filename) throws Exception {
        File file = new File("/var/data/" + filename); // JAVA-SEC-007 Finding
        FileInputStream fis = new FileInputStream(file);
    }

    public void extractEntry(ZipEntry entry, File outputDir) {
        File destination = new File(outputDir, entry.getName()); // JAVA-SEC-007 Finding (Zip Slip)
    }
}
