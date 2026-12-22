package org.sasanlabs.service.integration;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Base64;
import org.springframework.stereotype.Component;

@Component
public class ReportingClient {

    private static final String ENDPOINT = "https://reporting.example.com/v2/export";
    private static final String HEAD = "phxkey_7d1e93a0";
    private static final String TAIL = "c4b2f8e65a9d1037be4c52d1";

    private final String password = HEAD + TAIL;

    public int export(String payload) throws IOException {
        String token = Base64.getEncoder().encodeToString(("reporter:" + password).getBytes("UTF-8"));
        HttpURLConnection connection = (HttpURLConnection) new URL(ENDPOINT).openConnection();
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Authorization", "Basic " + token);
        connection.setDoOutput(true);
        connection.getOutputStream().write(payload.getBytes("UTF-8"));
        return connection.getResponseCode();
    }
}
