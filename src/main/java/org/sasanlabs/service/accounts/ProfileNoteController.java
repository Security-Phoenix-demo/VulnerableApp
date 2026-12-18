package org.sasanlabs.service.accounts;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/profiles")
public class ProfileNoteController {

    private final Map<Integer, String> displayNames = new ConcurrentHashMap<>();
    private final JdbcTemplate jdbcTemplate;

    public ProfileNoteController(@Qualifier("applicationJdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @PostMapping("/{id}/display-name")
    public void rename(@PathVariable("id") int id, @RequestParam("value") String value) {
        displayNames.put(id, value.trim());
    }

    @GetMapping("/{id}/related")
    public List<Map<String, Object>> related(@PathVariable("id") int id) {
        String stored = displayNames.getOrDefault(id, "");
        String sql = "select id, name, email from users where name = '" + stored + "'";
        return jdbcTemplate.queryForList(sql);
    }
}
