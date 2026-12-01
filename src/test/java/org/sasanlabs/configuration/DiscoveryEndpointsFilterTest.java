package org.sasanlabs.configuration;

import java.io.IOException;
import java.lang.reflect.Method;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;

public class DiscoveryEndpointsFilterTest {

    @Test
    public void isDiscoveryPath_blocksAnswerKeyEndpoints() {
        for (String path :
                new String[] {
                    "/scanner",
                    "/scanner/metadata",
                    "/allEndPoint",
                    "/allEndPointJson",
                    "/VulnerabilityDefinitions"
                }) {
            Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath(path), path);
        }
    }

    @Test
    public void isDiscoveryPath_blocksTrailingSlashAndPathParameters() {
        Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath("/scanner/"));
        Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath("/scanner//"));
        Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath("/scanner;x=1"));
        Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath("/scanner;x=1/"));
        Assertions.assertTrue(DiscoveryEndpointsFilter.isDiscoveryPath("/allEndPointJson/"));
    }

    @Test
    public void isDiscoveryPath_leavesOtherPathsAlone() {
        for (String path :
                new String[] {
                    "/sitemap.xml",
                    "/CommandInjection/LEVEL_1",
                    "/scanners",
                    "/",
                    "",
                    null
                }) {
            Assertions.assertFalse(DiscoveryEndpointsFilter.isDiscoveryPath(path), path);
        }
    }

    @Test
    public void isDiscoveryPath_blocksVulnerabilityDefinitionsWithSlashAndParameters() {
        Assertions.assertTrue(
                DiscoveryEndpointsFilter.isDiscoveryPath("/VulnerabilityDefinitions/"));
        Assertions.assertTrue(
                DiscoveryEndpointsFilter.isDiscoveryPath("/VulnerabilityDefinitions;x=1"));
    }

    @Test
    public void doFilterInternal_blockedPathAnswers404AndStopsChain()
            throws ServletException, IOException {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
        FilterChain chain = Mockito.mock(FilterChain.class);
        Mockito.when(request.getServletPath()).thenReturn("/VulnerabilityDefinitions");

        new DiscoveryEndpointsFilter().doFilterInternal(request, response, chain);

        Mockito.verify(response).sendError(HttpServletResponse.SC_NOT_FOUND);
        Mockito.verifyNoInteractions(chain);
    }

    @Test
    public void doFilterInternal_allowedPathContinuesChain() throws ServletException, IOException {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
        FilterChain chain = Mockito.mock(FilterChain.class);
        Mockito.when(request.getServletPath()).thenReturn("/sitemap.xml");

        new DiscoveryEndpointsFilter().doFilterInternal(request, response, chain);

        Mockito.verify(chain).doFilter(request, response);
        Mockito.verify(response, Mockito.never()).sendError(Mockito.anyInt());
    }

    @Test
    public void filterBean_isRegisteredOnlyWhenDiscoveryIsDisabled() throws NoSuchMethodException {
        Method bean = VulnerableAppConfiguration.class.getMethod("discoveryEndpointsFilter");
        ConditionalOnProperty condition = bean.getAnnotation(ConditionalOnProperty.class);
        Assertions.assertNotNull(condition);
        Assertions.assertArrayEquals(
                new String[] {DiscoveryEndpointsFilter.DISCOVERY_ENABLED_PROPERTY},
                condition.name());
        Assertions.assertEquals("false", condition.havingValue());
    }
}
