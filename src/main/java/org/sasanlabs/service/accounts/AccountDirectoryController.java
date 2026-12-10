package org.sasanlabs.service.accounts;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/directory")
public class AccountDirectoryController {

    private final AccountDirectoryService service;

    public AccountDirectoryController(AccountDirectoryService service) {
        this.service = service;
    }

    @GetMapping("/entries")
    public List<Map<String, Object>> entries(@RequestParam("q") String fragment) {
        return service.findEntries(fragment);
    }
}
