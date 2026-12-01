package org.sasanlabs.configuration;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Answers 404 for the discovery endpoints that publish the vulnerability answer key. Registered
 * only when {@code vulnerableapp.discovery.enabled=false} (see {@link VulnerableAppConfiguration}).
 * {@code /VulnerabilityDefinitions} is included because it lists the variants and CWE ids of every
 * level. The sitemap and the vulnerability endpoints are not affected.
 */
public class DiscoveryEndpointsFilter extends OncePerRequestFilter {

    public static final String DISCOVERY_ENABLED_PROPERTY = "vulnerableapp.discovery.enabled";

    private static final Set<String> DISCOVERY_PATHS =
            new HashSet<>(
                    Arrays.asList(
                            "/scanner",
                            "/scanner/metadata",
                            "/allEndPoint",
                            "/allEndPointJson",
                            "/VulnerabilityDefinitions"));

    /**
     * @param servletPath servlet path with the context path already stripped
     * @return true if the path is one of the discovery endpoints, ignoring trailing slashes and
     *     path parameters
     */
    static boolean isDiscoveryPath(String servletPath) {
        if (servletPath == null) {
            return false;
        }
        String path = servletPath;
        int parameterStart = path.indexOf(';');
        if (parameterStart >= 0) {
            path = path.substring(0, parameterStart);
        }
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') {
            end--;
        }
        return DISCOVERY_PATHS.contains(path.substring(0, end));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (isDiscoveryPath(request.getServletPath())) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        filterChain.doFilter(request, response);
    }
}
