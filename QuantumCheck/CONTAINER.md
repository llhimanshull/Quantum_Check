# Container runtime pins

The image is restricted to Linux/amd64 and pins both Temurin stages by immutable manifest digest:

- Build: `eclipse-temurin:21.0.13.1_2-jdk-jammy`
- Runtime: `eclipse-temurin:21.0.13.1_2-jre-jammy`
- Both base-image digests identify the `linux/amd64` manifests. Build with `--platform linux/amd64` so Docker selects the intended architecture.
- OpenSSL source: official OpenSSL 3.5.10 release, SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`

To refresh these pins, select the latest supported Temurin 21 patch and the matching amd64 JDK/JRE manifests from Docker Hub, then update both tag and digest in `Dockerfile`. Select the latest supported OpenSSL 3.5 LTS patch from the official downloads page and update `OPENSSL_VERSION` and `OPENSSL_SHA256` together. Confirm the source checksum against OpenSSL's published `.sha256` file before merging. Rebuild and run `scripts/container-smoke.ps1`.

Manual checkpoint (PowerShell, from `QuantumCheck`):

```powershell
docker build --platform linux/amd64 -t quantumcheck:milestone-3 .
./scripts/container-smoke.ps1
```

The smoke script checks the installed OpenSSL version and performs a TLS 1.3 handshake from the container to `cloudflare.com:443`, offering only `X25519MLKEM768`. It fails unless OpenSSL reports `Negotiated TLS1.3 group: X25519MLKEM768`. The container therefore needs outbound DNS and TCP port 443 access; this check depends on the remote endpoint and network being available.
