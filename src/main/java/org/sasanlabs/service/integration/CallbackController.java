package org.sasanlabs.service.integration;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/callbacks")
public class CallbackController {

    private final Map<String, String> config = new ConcurrentHashMap<>();

    @PostMapping("/config")
    public void configure(@RequestParam("key") String key, @RequestParam("value") String value) {
        config.put(key, value);
    }

    @PostMapping("/ping")
    public String ping() throws IOException {
        String target = config.getOrDefault("callbackUrl", "https://status.example.com/ping");
        try (InputStream in = new URL(target).openStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toString("UTF-8");
        }
    }
}
