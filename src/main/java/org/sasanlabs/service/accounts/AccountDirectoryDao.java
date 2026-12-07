package org.sasanlabs.service.accounts;

import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class AccountDirectoryDao {

    private final JdbcTemplate jdbcTemplate;

    public AccountDirectoryDao(@Qualifier("applicationJdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<Map<String, Object>> findByEmailFragment(String fragment) {
        String sql = "select id, name, email from users where email like '%" + fragment + "%'";
        return jdbcTemplate.queryForList(sql);
    }
}
