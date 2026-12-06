# Quantum Encryption Scanner — Visual Design

These diagrams describe the planned v1 application. They are planning artifacts, not implementation code.

## 1. Scan flow

```mermaid
flowchart TD
    V[Visitor enters hostname] --> F[Static HTML / JavaScript frontend]
    F -->|POST scan request| R[Rate limit and scan controller]
    R --> I{Bare hostname valid?}
    I -->|No| E1[Return input error]
    I -->|Yes| N[Normalize hostname\nlowercase · trim trailing dot · IDN to punycode]
    N --> D[Resolve DNS once]
    D --> S{All returned addresses public and allowed?}
    S -->|No| E2[Reject destination]
    S -->|Yes| P[Pin validated address set\nBoth scanners connect only to these addresses\nSNI remains normalized hostname]
    P --> C[Java TLS chain inspection\npermissive trust manager]
    P --> K[OpenSSL 3.5 TLS probes\nargument array · strict timeouts]

    C --> C1{Handshake yielded peer chain?}
    C1 -->|Yes| C2[Record served certificates and metadata\nflag non-leaf ECDSA P-256 keys]
    C1 -->|No| C3[Record chain unavailable\nseparately from certificate validation findings]

    K --> A[Probe A · TLS 1.3\nX25519MLKEM768 only]
    A --> A1{A succeeds?}
    A1 -->|Yes| H[Key exchange: hybrid supported\nrecord negotiated group]
    A1 -->|No| B[Probe B · TLS 1.3\nX25519 / P-256 / P-384 only]
    B --> B1{B succeeds?}
    B1 -->|Yes| CL[Key exchange: classical only]
    B1 -->|No| T[Probe C · TLS 1.2\nclassical groups]
    T --> T1{C succeeds?}
    T1 -->|Yes| T12[Key exchange: TLS 1.2 only,\nhybrid key exchange not possible]
    T1 -->|No| U[Key exchange: unreachable /\ncould not complete handshake]

    C2 --> M[Compare Java and OpenSSL leaf fingerprints\nclassify conflicting retries / backends]
    C3 --> M
    H --> M
    CL --> M
    T12 --> M
    U --> M
    M --> MIX{Different leaf fingerprints\nor inconsistent retry observations?}
    MIX -->|Yes| MI[Overall observation state: mixed / inconclusive\nshow each probe; never green]
    MIX -->|No| RULE[Rules engine maps findings separately]
    MI --> RESP[Build public response\nno resolved or connected IPs; count may be included]
    RULE --> RESP
    RESP --> UI[Frontend displays report]
    UI --> SEPARATE[1 · Certificate chain status\nbased on the chain this server presented]
    UI --> LEAF[2 · Server leaf key status]
    UI --> KX[3 · Key exchange status]
    UI --> LIMITS[Point-in-time caveats\nclient / region / CDN / load balancer / backend variation\nChrome may build a different certificate path]
```

## 2. Application architecture

```mermaid
flowchart LR
    subgraph Client[Visitor's browser]
        UI[Single static HTML / JavaScript app]
    end

    subgraph App[One Dockerized Spring Boot application · Java 21]
        STATIC[Static asset hosting]
        API[Scan controller]
        LIMIT[Bucket4j rate limiting\n~5 scans/min/IP · ~30/min global starting assumptions]
        VALID[Hostname validation\nbare hostname · normalize IDN · reject URL / path / port / IP literal]
        DNS[One-time DNS resolution\nreject private / loopback / link-local / internal IPv4 and IPv6]
        PIN[Validated address set\nsame pinned destination for every probe\nSNI = normalized hostname]
        ORCH[Bounded scan worker / coordinator\nconnect, read, and process timeouts]
        JAVA[Java chain scanner\nTemurin 21 · permissive trust manager · SNI]
        OPEN[OpenSSL adapter\n/opt/openssl/bin/openssl 3.5.x\nargument arrays · TLS 1.3 A/B · TLS 1.2 C fallback]
        COMP[Evidence reconciliation\nleaf fingerprint comparison · retries · mixed/inconclusive]
        RULES[Rules engine]
        RESP[Public JSON response model]
        CACHE[Short-lived cache\n1 hour per domain · no database]
        LOG[Restricted diagnostic logs\nIPs server-side only · 14-day retention · no user IDs]
    end

    subgraph External[External destination]
        HOST[Target host :443\nTLS only · no HTTP request · no redirects]
    end

    UI <-->|HTML / JavaScript| STATIC
    UI -->|POST hostname| API
    API --> LIMIT --> VALID --> DNS --> PIN --> ORCH
    ORCH --> JAVA
    ORCH --> OPEN
    JAVA -->|TLS handshake to pinned address; SNI hostname| HOST
    OPEN -->|TLS probes to same pinned address; SNI hostname| HOST
    JAVA --> COMP
    OPEN --> COMP
    COMP --> RULES --> RESP
    LIMIT -. check / update .-> CACHE
    API -->|JSON report| UI
    ORCH -. operational diagnostics .-> LOG
    DNS -. operational diagnostics only .-> LOG

    NOTE[Report exposes three separate findings, never one overall green tick.\nNo database; best-effort availability; small bounded worker pool.]
    RESP -.-> NOTE
```

### Report interpretation carried by the UI

- Certificate-chain status describes only the chain served in this scan and is labeled **“based on the chain this server presented.”** Chrome may build another path, including through cross-signed intermediates, so this is an indicator rather than a prediction of Chrome's outcome.
- Leaf/server key status is distinct from CA/intermediate key findings. A P-256 CA-chain observation is not evidence of a demonstrated practical break of P-256.
- Key-exchange status reflects the groups negotiated in these specific probes. A failed hybrid-only probe does not mean classical-only; Probe B must succeed for that finding.
- Conflicting backend or retry observations produce **“mixed/inconclusive”** and show each probe's result, with the agreed CDN/load-balancer explanation.
- If the UI includes the Chrome date claim, use: **“Chrome plans to distrust P-256 CA keys from March 15, 2027.”** Cite the primary Chrome announcement in the UI.
