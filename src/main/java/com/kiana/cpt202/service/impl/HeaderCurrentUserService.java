package com.kiana.cpt202.service.impl;

import com.kiana.cpt202.security.JwtProvider;
import com.kiana.cpt202.service.CurrentUserService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class HeaderCurrentUserService implements CurrentUserService {

    private final JwtProvider jwtProvider;

    public HeaderCurrentUserService(JwtProvider jwtProvider) {
        this.jwtProvider = jwtProvider;
    }

    @Override
    public Long getCurrentUserId() {
        String token = extractToken();
        if (token == null) {
            return null;
        }
        try {
            return jwtProvider.getUserId(token);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public String getCurrentUserRole() {
        String token = extractToken();
        if (token == null) {
            return null;
        }
        try {
            return jwtProvider.getRole(token);
        } catch (Exception e) {
            return null;
        }
    }

    private String extractToken() {
        ServletRequestAttributes attrs =
                (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attrs == null) {
            return null;
        }
        HttpServletRequest request = attrs.getRequest();
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7);
        }
        return null;
    }
}
