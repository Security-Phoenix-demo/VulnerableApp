package org.sasanlabs.service.integration;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import org.springframework.stereotype.Component;

@Component
public class MailGatewayClient {

    private static final String GATEWAY = "https://mail-gateway.example.com/v1/messages";
    private static final String apiKey = "phxkey_3f9a1c7e5b2d4086a1f3c9e7b5d20486";

    public int send(String body) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(GATEWAY).openConnection();
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Authorization", "Bearer " + apiKey);
        connection.setDoOutput(true);
        connection.getOutputStream().write(body.getBytes("UTF-8"));
        return connection.getResponseCode();
    }
}
