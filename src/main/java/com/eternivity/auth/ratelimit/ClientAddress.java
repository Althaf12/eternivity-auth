package com.eternivity.auth.ratelimit;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The visitor's address. Behind Cloudflare Tunnel every request arrives from the local tunnel,
 * so the real address is in CF-Connecting-IP. That header is trusted only when the request
 * really came from this machine; from anywhere else a client could invent it (audit M15).
 */
public final class ClientAddress {

    private ClientAddress() {
    }

    public static String of(HttpServletRequest request) {
        String remote = request.getRemoteAddr();
        if (isLoopback(remote)) {
            String cf = request.getHeader("CF-Connecting-IP");
            if (cf != null && !cf.isBlank() && cf.length() <= 45) {
                return cf.trim();
            }
        }
        return remote;
    }

    private static boolean isLoopback(String address) {
        return address != null && (address.equals("127.0.0.1") || address.equals("::1")
                || address.equals("0:0:0:0:0:0:0:1") || address.startsWith("127."));
    }
}
