package org.sasanlabs.service.catalog;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/catalog")
public class ProductLookup {

    private final NamedParameterJdbcTemplate namedTemplate;

    public ProductLookup(NamedParameterJdbcTemplate namedTemplate) {
        this.namedTemplate = namedTemplate;
    }

    @GetMapping("/lookup")
    public List<Map<String, Object>> lookup(@RequestParam("name") String name) {
        String sql = "select id, name from cars where name = :name";
        return namedTemplate.queryForList(sql, new MapSqlParameterSource("name", name));
    }
}
