package org.sasanlabs.service.inventory;

import java.io.IOException;
import org.springframework.stereotype.Component;

@Component
public class LegacyShellRunner {

    public String describe() {
        return "inventory-maintenance";
    }

    private static Process runShell(String command) throws IOException {
        return Runtime.getRuntime().exec(new String[] {"sh", "-c", command});
    }
}
