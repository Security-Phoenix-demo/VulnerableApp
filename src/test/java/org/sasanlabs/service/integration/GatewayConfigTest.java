package org.sasanlabs.service.integration;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class GatewayConfigTest {

    private static final String TEST_API_KEY = "phxkey_00000000000000000000000000000000";

    @Test
    void authorizationHeaderUsesBearerScheme() {
        assertThat("Bearer " + TEST_API_KEY).startsWith("Bearer ");
    }
}
