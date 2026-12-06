# Quantum Check

Quantum Check is a point-in-time post-quantum TLS readiness scanner. It reports separate observations for the certificate chain presented by a host, its leaf key, and the key exchange observed by this scanner. It does not guarantee what every browser, region, or visitor will observe.

## Deploy to Render

This repository includes a Render Blueprint at `render.yaml`. To deploy:

1. Push this repository to GitHub's `main` branch.
2. In Render, choose **New → Blueprint**, connect `llhimanshull/Quantum_Check`, and apply the Blueprint.
3. Render builds the Docker image from `QuantumCheck/Dockerfile`, exposes `/actuator/health` as its health check, and redeploys when `main` changes.
4. Open the service URL and use the scanner. The app listens on Render's `PORT` environment variable.

The Blueprint uses Render's Free web service plan. Free services can spin down after inactivity and have limited CPU and memory; the first scan after a spin-down can take longer. See [Render's free instance limits](https://render.com/docs/free).

## Local development

From `QuantumCheck`, run:

```powershell
.\mvnw.cmd spring-boot:run
```

The app listens on port 8080 unless `PORT` is set. The container image and OpenSSL build details are in [QuantumCheck/CONTAINER.md](QuantumCheck/CONTAINER.md); operational limits and logging guidance are in [QuantumCheck/OPERATIONS.md](QuantumCheck/OPERATIONS.md).
