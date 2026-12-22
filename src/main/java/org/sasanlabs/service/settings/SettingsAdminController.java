package org.sasanlabs.service.settings;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/settings/admin")
public class SettingsAdminController {

    private final Map<String, String> settings = new ConcurrentHashMap<>();

    @GetMapping("/list")
    public Map<String, String> list(HttpServletRequest request) {
        AccessGuard.requireRole(request, "ADMIN");
        return settings;
    }

    @PostMapping("/update")
    public void update(
            HttpServletRequest request,
            @RequestParam("key") String key,
            @RequestParam("value") String value) {
        AccessGuard.requireRole(request, "ADMIN");
        settings.put(key, value);
    }

    @DeleteMapping("/clear")
    public void clear(@RequestParam("key") String key) {
        settings.remove(key);
    }
}
