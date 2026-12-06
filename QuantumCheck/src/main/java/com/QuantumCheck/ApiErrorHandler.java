package com.QuantumCheck;

import java.time.Instant;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;
import jakarta.servlet.http.HttpServletRequest;

/** Returns actionable API errors without exposing resolved destination addresses. */
@RestControllerAdvice
public class ApiErrorHandler {
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<ApiError> handleStatus(ResponseStatusException exception, HttpServletRequest request) {
        String reason = exception.getReason() == null ? "Request could not be completed" : exception.getReason();
        String code = errorCode(reason);
        return ResponseEntity.status(exception.getStatusCode()).body(new ApiError(Instant.now(),
                exception.getStatusCode().value(), HttpStatus.valueOf(exception.getStatusCode().value()).getReasonPhrase(),
                code, reason, request.getRequestURI()));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> handleUnreadableBody(HttpServletRequest request) {
        return ResponseEntity.badRequest().body(new ApiError(Instant.now(), 400, "Bad Request",
                "invalid_json", "Request body must be valid JSON with a hostname field.", request.getRequestURI()));
    }

    private String errorCode(String reason) {
        if (reason.equals("hostname is required")) return "hostname_required";
        if (reason.startsWith("Enter a bare hostname")) return "invalid_hostname";
        if (reason.equals("Hostname could not be resolved")) return "dns_resolution_failed";
        if (reason.startsWith("Hostname resolves to a non-public or unsafe address")) return "unsafe_destination";
        if (reason.startsWith("Hostname resolves to an invalid address")) return "invalid_dns_answer";
        return "request_rejected";
    }

    public record ApiError(Instant timestamp, int status, String error, String code,
            String message, String path) { }
}
