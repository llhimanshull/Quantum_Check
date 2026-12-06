# Quantum Encryption Scanner Project Context

This file records the project decisions and brief so future chats working in this project can pick up the same context.

## Current instruction

The user has explicitly authorized implementation, one milestone at a time. For each milestone, implement only the agreed small slice, provide manual run/test steps and prerequisites, then wait for the user's test feedback before moving to the next milestone. Do not run tests on the user's behalf.

## Execution plan and durable progress (updated 2026-12-06)

Use this section as the handoff between project chats. Keep status labels accurate: planned work is not completed work. The user will say **"start execution"** to resume from the next uncompleted milestone after creating a new chat.

### Milestones

1. **Hostname input contract** — implement a minimal API slice that accepts a bare hostname, normalizes case/trailing dot/IDN, rejects URL/path/port/userinfo/IP literal and invalid labels; provide a manual API test checkpoint. (Implemented and user-confirmed working.)
2. **DNS safety and connection pinning** — resolve once, reject non-public IPv4/IPv6, carry validated addresses to both probes, connect to those addresses with SNI. (DNS resolution and filtering implemented; TLS connection pinning awaits probe milestones.)
3. **Runtime container and OpenSSL** — select verified Temurin 21 amd64 tag/digest and pinned OpenSSL 3.5.x source; add Docker build and smoke checks. (Implemented and user-confirmed working.)
4. **Certificate chain inspection** — permissive Java TLS capture, certificate metadata, chain-specific P-256 CA finding, and inability-to-obtain-chain states.
5. **Key exchange probes** — OpenSSL A/B/C probes, timeouts, negotiated group parsing, Java/OpenSSL fingerprint comparison, retries and mixed/inconclusive classification.
6. **Rules and API report model** — three separate findings, approved copy, conflict handling, no public IP disclosure. (Implemented and user-confirmed working in the Docker runtime.)
7. **Abuse controls and operations** — bounded work pool, per-IP/global limits, one-hour cache and diagnostic-retention approach.
8. **Frontend and deployment** — single static UI, container packaging, deployment target and operational review.

### Progress snapshot

- Repository is a minimal Spring Boot 4.2.0 / Java 21 Maven starter in `QuantumCheck/`; main app class and default context-load test exist. Actuator, cache, validation, and WebMVC starters are present.
- No scanner implementation, API, Dockerfile, frontend, or deployment config existed at the start of this execution.
- No tests have been run by Codex. User owns manual application and feature testing. For manual checks, provide endpoint and JSON payload as separate Postman fields.
- Milestone 1 code: `POST /api/hostname/normalize` with `{"hostname":"..."}`; returns normalized ASCII hostname or HTTP 400. Implemented in `HostnameController`, `HostnameNormalizer`, and request/response records. No DNS lookup occurs in this milestone.
- User confirmed Milestone 1 works. When app is running with DevTools, source edits should restart it; otherwise stop with Ctrl+C and restart using `cd QuantumCheck; .\mvnw.cmd spring-boot:run`.
- Milestone 2 code: `POST /api/hostname/resolve` normalizes and resolves once, rejects the whole answer set if any address is non-public/unsafe, and returns hostname plus distinct address count only (never addresses). Validated addresses are held in `ResolvedDestination` for later pinned probes. DNS64 `64:ff9b::/96` answers are converted to their embedded IPv4 destination only after applying the normal public-IPv4 safety checks; this allows IPv4-only hosts to scan from DNS64 environments without trusting a private embedded target. Manual verification of this compatibility fix is pending.
- Milestone 2 manual feedback has not been recorded. The user explicitly directed work to proceed to Milestone 3; after Milestone 3 verification, continue only as the user directs.
- Milestone 3 code: Docker multi-stage image pins Temurin 21.0.13.1_2 Jammy JDK/JRE linux/amd64 manifests and builds OpenSSL 3.5.10 from its official source after SHA-256 validation. User built the image and confirmed `scripts/container-smoke.ps1` succeeds, with OpenSSL 3.5.10 and negotiated `X25519MLKEM768`. Milestone 3 is complete.
- Milestone 4 code: `POST /api/hostname/certificates/inspect` resolves and validates once, connects to each retained validated address with SNI and permissive Java TLS, returns presented certificate metadata, flags ECDSA P-256 keys on non-leaf certificates, and distinguishes unavailable chains. User supplied a successful `example.com` response showing the endpoint and P-256 CA finding work. Milestone 4 is complete; next milestone is 5, pending the user's direction to proceed.
- Milestone 5 core A/B/C implementation was manually confirmed by user with `example.com`; the third address showed `connect:errno=101`. Follow-up user clarification established that the main result must distinguish forced hybrid capability from the group selected when hybrid and classical groups are both offered. The key exchange endpoint now also runs Probe D, offering `X25519MLKEM768:X25519:secp256r1:secp384r1`; `verdict` reports the group selected by this scanner profile, while `capabilityVerdict` separately preserves the A/B/C capability/fallback classification. User confirmed Probe D reports `classical_negotiated_with_scanner_profile` and A/B/C correctly reports `classical_only` for `github.com`; Java/OpenSSL leaf fingerprints matched. The output must not be described as a universal browser/default result. A new `ApiErrorHandler` returns safe codes/messages for malformed JSON, invalid hostname, DNS failure, and unsafe DNS answers without exposing IP addresses. The DNS64 handling in Milestone 2 was updated to validate and map the standard `/96` embedded IPv4. Probe A failure output initially showed `"<NULL>"` and `"---"`; the parser now maps null groups to JSON null and uses specific handshake-failed summaries when OpenSSL output contains only generic summary lines. User's rebuild caught an illegal Java regex escape, which has been corrected. User's latest build/manual result confirmed the expected GitHub classification but still showed OpenSSL's generic `New, (NONE)` summary; the improved failure summary awaits rebuild/manual confirmation. DNS64/400 recheck is also pending; Codex did not run tests.
- Milestone 6 adds `POST /api/hostname/report/inspect` with three separate findings (presented certificate chain, leaf key, and key exchange), approved Chrome/chain wording, point-in-time notice, scanner-profile wording, and mixed/inconclusive explanation. Report includes address count but no resolved/connected IP addresses. A direct Windows run initially could not find `/opt/openssl/bin/openssl`; this is now classified as `scanner_unavailable`, not host unreachable, without exposing the local path. User manually confirmed the Docker report for `github.com`: three findings returned, Java/OpenSSL fingerprints matched, A/B/C capability classified `classical_only`, Probe D selected classical with the scanner profile, and no IP addresses were disclosed. Milestone 6 is complete. Next milestone is 7, pending the user's direction to proceed.
- Milestone 7 implementation is in progress, awaiting user rebuild/manual verification: scan inspection endpoints have an in-memory rolling limit of 5 requests per remote client address and 30 globally per minute, plus a four-request per-process semaphore; report responses are cached by normalized hostname for one hour and capped at 2,000 entries. `OPERATIONS.md` documents process-local behavior, proxy/header assumptions, timeout limits, and 14-day infrastructure log-retention guidance. The application itself does not log scan diagnostics or addresses. The user's first Docker build found `SC_TOO_MANY_REQUESTS` unavailable in the Servlet API; this was replaced with Spring's `HttpStatus.TOO_MANY_REQUESTS`. Codex did not run tests/build; user should rebuild and then continue manual API checks before Milestone 8.
- Milestone 8 frontend UX refresh: user confirmed the renderer fix works when served on `localhost:8081`. Necto Mono remains locally bundled with its SIL OFL license. Latest UI direction is a minimal two-page experience: scan page focused on hostname input and automatically scrolled results; separate `why.html` for research/news; local original research illustration; technical evidence remains expandable; printable positive-signal certificate retained. Styles use black/charcoal/lime from the supplied specimen, larger fluid type and controls, a 1.618 desktop column ratio, and content-driven responsive breakpoints. Sizing follows WCAG reflow and text resize guidance; no fixed viewport height is used. User reported a new scanner error after rebuilding the UI image; the home heading is shortened and scaled to stay within three lines on desktop. Frontend request handling now distinguishes connection failures from report-rendering failures and tolerates missing verdict strings. These changes await user Docker rebuild/manual review; Codex did not run tests/build. Deployment target and operational review remain for a later Milestone 8 slice.
- Design requirements and verified research links remain in the project brief above.

## Project goal

Build a public post-quantum readiness scanner. A user enters a bare hostname; the app inspects the TLS certificates and key exchange observed when connecting to that host. The intended audience includes developers/site owners and non-technical visitors checking a website.

The scanner reports observations, not a universal browser verdict or comprehensive security certification. There must not be one misleading overall green tick. Report three separate findings:

1. Certificate chain status.
2. Server leaf key status.
3. Key exchange status.

## User experience and report wording

- Report only the certificate chain served in this scan and the key exchange negotiated in each probe.
- Do not model Chrome's trust store or path-building behavior in v1.
- Label the chain verdict **"based on the chain this server presented"**.
- Explain that Chrome may build a different path, for example through cross-signed intermediates, so the result is an indicator and cannot guarantee Chrome's outcome.
- User-facing Chrome notice: **"Chrome plans to distrust P-256 CA keys from March 15, 2027."** Cite primary sources when the UI includes the claim.
- Do not claim a demonstrated practical break of P-256. The joint ONCD/NSA/CISA statement says recent advances "do not present an immediate and widespread threat" to current cryptography.
- State that results are point-in-time observations and may differ by client, region, CDN, load balancer, and backend.
- If observations conflict (different leaf fingerprints or inconsistent probe results on retry), return **"mixed/inconclusive"**, never green. Show each probe's finding and this explanatory copy: **"We saw different results from different servers behind this domain (common with CDNs and load balancers). These results may not apply to every visitor."**
- Public API responses must not list resolved or connected IP addresses. They may include the number of distinct addresses observed.

## Scanner behavior

### Input and destination safety

- Accept bare hostnames only. Reject URLs, paths, ports, IP literals, and userinfo.
- Normalize hostname: lowercase, remove a trailing dot, convert IDNs to punycode, validate total length and labels.
- Resolve DNS on the server. Reject private, loopback, link-local, and internal IPv4 and IPv6 addresses.
- Resolve once, validate the results, and ensure the Java and OpenSSL probes connect to the same validated address while sending SNI for the normalized hostname. Do not allow a second DNS lookup to bypass validation.
- The scanner makes no HTTP request; redirects are out of scope.

### Certificate inspection

- Use Java TLS (Temurin 21) with a permissive trust manager so expired/untrusted certificates can still be inspected where the TLS handshake permits.
- Send SNI. Extract the presented peer certificates and report for each: subject, issuer, validity dates, public-key algorithm, EC curve or RSA modulus bit length, and signature algorithm.
- Flag non-leaf certificates with ECDSA P-256 public keys. Keep this CA-chain finding distinct from the leaf/server key finding.
- A permissive trust manager does not guarantee a chain is available when the handshake itself fails; distinguish validation findings from inability to obtain a chain.

### OpenSSL and key-exchange probes

- Use OpenSSL 3.5.x LTS via the absolute path `/opt/openssl/bin/openssl`; do not rely on Ubuntu 24.04 Noble's system OpenSSL 3.0.x for ML-KEM.
- Preferred container approach: multi-stage build OpenSSL 3.5.x from a pinned official source release into `/opt/openssl`. Use a Temurin 21 image pinned to exact tag and linux/amd64 digest. Do not invent a tag/digest; look up current values when implementing and document the refresh procedure.
- Image/build smoke checks must verify `/opt/openssl/bin/openssl version` and run a real TLS 1.3 `s_client -groups X25519MLKEM768` handshake against a known supporting host.
- JDK is only for chain extraction; OpenSSL handles key-exchange probes.
- All key-exchange probes use TLS 1.3 except the explicit TLS 1.2 fallback:
  - Probe A (PQ): offer only `X25519MLKEM768`. Success means hybrid supported; record negotiated group.
  - Probe B (control): offer `X25519:secp256r1:secp384r1` only.
  - If B fails on TLS 1.3, run Probe C with TLS 1.2 classical groups. If C succeeds, report **"TLS 1.2 only, hybrid key exchange not possible"**. If all fail, report **"unreachable / could not complete handshake"**.
  - Verdict mapping: A succeeds => hybrid supported. A fails and B succeeds => classical only. Never say classical only unless B succeeded. All tests failing => unreachable, except C success gets its explicit TLS 1.2-only result.
- OpenSSL must print the leaf certificate; compare its fingerprint with Java's.
- Optional later enhancement: browser-like probe, hybrid first with classical fallback.

## Abuse controls, logs, caching, and operations

- Never put user input in a shell command string; pass argument arrays.
- Strict connect/read/process timeouts; starting assumption 10–15 seconds per probe.
- Starting launch assumptions: about 5 scans/minute per IP, 30 scans/minute globally, one-hour per-domain cache, and a small bounded worker pool.
- Best-effort availability; no SLA. Revisit capacity/rate assumptions if usage grows.
- Keep IPs only in server-side diagnostic logs, with 14-day retention and no user identifiers. Avoid accidental replication into longer-lived application/platform logs.
- Cache is short-lived; v1 has no database.

## Proposed stack and architecture

- Java 21, Eclipse Temurin latest 21.0.x patch; Spring Boot (Web, Validation, Actuator, Cache); Bucket4j rate limiting.
- One static HTML/JavaScript frontend served by the app; no database.
- Docker deployment to Render or Railway (Fly.io also considered) using a custom Dockerfile.
- Architecture: Controller -> hostname validation and SSRF guard -> Java chain scanner + OpenSSL key-exchange scanner -> rules engine -> JSON response -> static frontend.

## Verified primary-source background

- Chrome announcement: https://blog.google/security/keeping-https-connections-safe-in-chrome/
- NSA advisory: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Joint ONCD/NSA/CISA statement: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- Let's Encrypt guidance: https://letsencrypt.org/2026/12/03/crypto-algorithms
- OpenSSL 3.5 group configuration: https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/
- OpenSSL s_client: https://docs.openssl.org/3.5/man1/openssl-s_client/

Chrome says it intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of March 15, 2027, with a full-page interstitial for sites whose certificates chain to a P-256 CA. This is distinct from its separate encouragement that operators migrate their own server keys and use hybrid key agreement.

Let's Encrypt recommends ACME clients default to P-384 ECDSA or RSA 3072 for end-entity certificates. Do not conflate that with all CA/intermediate key choices.

## Suggested build order once authorized

1. Finalize API/report wording, verdict mapping, error states, and mixed/inconclusive behavior.
2. Pin the current Temurin 21 linux/amd64 tag and digest; establish refresh procedure.
3. Design and implement hostname validation, one-time DNS resolution, IP filtering, and same-IP connection pinning.
4. Build pinned OpenSSL 3.5.x into `/opt/openssl`; verify runtime version and hybrid handshake in build/CI smoke checks.
5. Implement Java chain extraction and OpenSSL leaf fingerprint comparison.
6. Implement TLS 1.3 probes A/B, TLS 1.2 fallback C, group parsing, timeouts, and retry/conflict classification.
7. Add rules engine, response model, rate limits, bounded workers, one-hour cache, and short-retention diagnostics.
8. Build frontend, package, and deploy on Render or Railway; revisit operational limits as usage grows.
