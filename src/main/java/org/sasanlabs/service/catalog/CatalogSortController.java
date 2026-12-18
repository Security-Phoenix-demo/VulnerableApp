package org.sasanlabs.service.catalog;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/catalog")
public class CatalogSortController {

    private static final List<String> SORTABLE = Arrays.asList("id", "name");

    private final JdbcTemplate jdbcTemplate;

    public CatalogSortController(@Qualifier("applicationJdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/cars")
    public List<Map<String, Object>> cars(@RequestParam("sort") String sort) {
        if (!SORTABLE.contains(sort)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported sort");
        }
        return jdbcTemplate.queryForList("select id, name from cars order by " + sort);
    }
}
