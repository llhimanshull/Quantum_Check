package com.QuantumCheck;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** In-memory scan admission control: per-client/global rolling limits and bounded concurrency. */
@Component
public class ScanAbuseControlFilter extends OncePerRequestFilter {
    private static final Duration WINDOW = Duration.ofMinutes(1);
    private static final int PER_CLIENT_LIMIT = 5;
    private static final int GLOBAL_LIMIT = 30;
    private final Map<String, Deque<Long>> clientRequests = new HashMap<>();
    private final Deque<Long> globalRequests = new ArrayDeque<>();
    private final Semaphore workers = new Semaphore(4);
    private final Clock clock = Clock.systemUTC();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !(path.equals("/api/hostname/certificates/inspect")
                || path.equals("/api/hostname/key-exchange/inspect")
                || path.equals("/api/hostname/report/inspect"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientKey = request.getRemoteAddr(); // Deliberately ignore caller-controlled forwarding headers.
        long now = clock.millis();
        synchronized (this) {
            prune(globalRequests, now);
            clientRequests.entrySet().removeIf(entry -> {
                prune(entry.getValue(), now);
                return entry.getValue().isEmpty();
            });
            Deque<Long> client = clientRequests.computeIfAbsent(clientKey, ignored -> new ArrayDeque<>());
            prune(client, now);
            if (globalRequests.size() >= GLOBAL_LIMIT || client.size() >= PER_CLIENT_LIMIT) {
                reject(response, HttpStatus.TOO_MANY_REQUESTS.value(),
                        "scan_rate_limited", "Scan rate limit reached. Please try again later.");
                return;
            }
            globalRequests.addLast(now);
            client.addLast(now);
        }
        if (!workers.tryAcquire()) {
            reject(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                    "scanner_busy", "The scanner is busy. Please try again shortly.");
            return;
        }
        try {
            chain.doFilter(request, response);
        } finally {
            workers.release();
        }
    }

    private void prune(Deque<Long> requests, long now) {
        while (!requests.isEmpty() && now - requests.peekFirst() >= WINDOW.toMillis()) requests.removeFirst();
    }

    private void reject(HttpServletResponse response, int status, String code, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}");
    }
}
