package org.sasanlabs.service.documents;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/records")
public class DocumentRecordController {

    static class DocumentRecord {
        final int id;
        final String owner;
        final String body;

        DocumentRecord(int id, String owner, String body) {
            this.id = id;
            this.owner = owner;
            this.body = body;
        }
    }

    private final Map<Integer, DocumentRecord> records = new ConcurrentHashMap<>();

    public DocumentRecordController() {
        records.put(1, new DocumentRecord(1, "alice", "Quarterly notes"));
        records.put(2, new DocumentRecord(2, "bob", "Supplier terms"));
    }

    @GetMapping("/mine")
    public List<String> mine(HttpSession session) {
        String userId = (String) session.getAttribute("userId");
        List<String> bodies = new ArrayList<>();
        for (DocumentRecord record : records.values()) {
            if (record.owner.equals(userId)) {
                bodies.add(record.body);
            }
        }
        return bodies;
    }

    @GetMapping("/{id}")
    public ResponseEntity<String> byId(@PathVariable("id") int id) {
        DocumentRecord record = records.get(id);
        if (record == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        return ResponseEntity.ok(record.body);
    }
}
