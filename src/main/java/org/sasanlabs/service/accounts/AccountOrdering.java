package org.sasanlabs.service.accounts;

import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/accounts")
public class AccountOrdering {

    private final JdbcTemplate jdbcTemplate;

    public AccountOrdering(@Qualifier("applicationJdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/by-email")
    public List<Map<String, Object>> byEmail(@RequestParam("email") String email) {
        String sql = "select id, name from users where email = ? ORDER BY " + "name";
        return jdbcTemplate.queryForList(sql, email);
    }
}
