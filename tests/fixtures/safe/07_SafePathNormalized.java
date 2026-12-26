package com.example.safe;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

public class SafePathService {
    public void readFileSafe(String filename) throws IOException {
        File baseDir = new File("/var/data");
        File file = new File(baseDir, filename);
        if (file.getCanonicalPath().startsWith(baseDir.getCanonicalPath())) {
            FileInputStream fis = new FileInputStream(file);
        }
    }

    public void extractEntrySafe(ZipEntry entry, File outputDir) throws IOException {
        File destFile = new File(outputDir, entry.getName());
        String canonicalDest = destFile.getCanonicalPath();
        if (canonicalDest.startsWith(outputDir.getCanonicalPath())) {
            // Safe extracted path
        }
    }
}
