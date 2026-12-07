package org.sasanlabs.service.documents;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/documents")
public class DocumentStoreController {

    private static final File ROOT = new File("/var/data/documents");

    @GetMapping("/content")
    public ResponseEntity<byte[]> content(@RequestParam("name") String name) throws IOException {
        File target = new File(ROOT, name);
        if (!target.getPath().startsWith(ROOT.getPath())) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        return ResponseEntity.ok(Files.readAllBytes(target.toPath()));
    }
}
