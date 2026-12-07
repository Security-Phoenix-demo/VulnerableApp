package org.sasanlabs.service.accounts;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class AccountDirectoryService {

    private final AccountDirectoryDao dao;

    public AccountDirectoryService(AccountDirectoryDao dao) {
        this.dao = dao;
    }

    public List<Map<String, Object>> findEntries(String fragment) {
        String normalized = fragment == null ? "" : fragment.trim();
        if (normalized.isEmpty()) {
            return Collections.emptyList();
        }
        return dao.findByEmailFragment(normalized);
    }
}
