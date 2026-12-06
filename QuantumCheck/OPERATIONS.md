# Scan operations (Milestone 7)

## Admission control

- Certificate, key-exchange, and report inspection endpoints share an in-memory rolling limit of 5 requests per client address and 30 requests globally per minute.
- The client address comes from the servlet connection; caller-provided `Forwarded` and `X-Forwarded-For` headers are ignored to prevent spoofing. If the app runs behind a proxy, configure the proxy/network boundary so direct access is blocked. Do not enable untrusted forwarded-header processing.
- At most 4 scans run concurrently in each application process. Requests over the rolling limit receive HTTP 429 (`scan_rate_limited`); requests over the worker limit receive HTTP 503 (`scanner_busy`).
- Limits and cache are process-local. Multiple replicas each have their own capacity and counters; v1 does not coordinate them.

## Cache

- Completed `/api/hostname/report/inspect` responses are cached by normalized hostname for one hour, up to 2,000 entries. Cache storage is in memory and clears on restart.
- Cached public responses contain no resolved or connected IP addresses. A cache hit returns the same point-in-time observations until expiry.
- The lower-level certificate and key-exchange inspection endpoints are rate-limited but do not use the report cache.

## Diagnostics and retention

- The application does not write scan diagnostic records or client IP addresses to its own logs. Do not add hostname, client address, resolved address, or probe output to general application logs.
- OpenSSL observations returned by the API contain address indexes only, not addresses. Keep infrastructure access logs disabled for scan request paths or configure the platform to redact client addresses and expire any retained operational logs within 14 days. Avoid user identifiers in diagnostic retention.
- No database or persistent cache is used. Review platform logging, proxy logging, and retention settings before public deployment because those are outside the application's control.

## Timeout behavior

- Java certificate connections use 10-second connect and read timeouts.
- Each OpenSSL process has a 15-second timeout. The probe set may make multiple attempts against each validated DNS address; an overall request can therefore take longer than one probe timeout.
