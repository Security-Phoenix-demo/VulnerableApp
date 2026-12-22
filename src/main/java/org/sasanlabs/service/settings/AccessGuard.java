package org.sasanlabs.service.settings;

import javax.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public final class AccessGuard {

    private AccessGuard() {}

    public static void requireRole(HttpServletRequest request, String role) {
        if (!role.equals(request.getSession().getAttribute("role"))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "role required");
        }
    }
}
