package org.sasanlabs.service.impl;

import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountLookupService {

    private final JdbcTemplate jdbcTemplate;

    public AccountLookupService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/accounts/lookup")
    public ResponseEntity<List<Map<String, Object>>> lookup(@RequestParam String name) {
        return ResponseEntity.ok(
                jdbcTemplate.queryForList("select * from users where name = '" + name + "'"));
    }
}
