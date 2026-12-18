package org.sasanlabs.service.inventory;

import java.io.FileInputStream;
import java.io.IOException;
import java.util.Properties;
import org.springframework.stereotype.Component;

@Component
public class StockReportJob {

    public Properties loadThresholds(String path) {
        Properties properties = new Properties();
        try (FileInputStream in = new FileInputStream(path)) {
            properties.load(in);
        } catch (IOException e) {
            e.printStackTrace();
        }
        return properties;
    }

    public int safeCount(String raw) {
        try {
            return Integer.parseInt(raw);
        } catch (Exception e) {
            return 0;
        }
    }
}
