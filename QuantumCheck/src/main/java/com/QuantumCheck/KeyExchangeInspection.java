package com.QuantumCheck;

import java.io.ByteArrayInputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CompletableFuture;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Runs pinned OpenSSL key exchange probes against the validated DNS answer set. */
public class KeyExchangeInspection {
    private static final String OPENSSL = "/opt/openssl/bin/openssl";
    private static final Duration PROCESS_TIMEOUT = Duration.ofSeconds(15);
    private static final int ATTEMPTS_PER_ADDRESS = 2;
    private static final Pattern GROUP = Pattern.compile("(?im)^\\s*(?:Peer Temp Key|Server Temp Key|Negotiated TLSv?1\\.3 group)\\s*:\\s*(.+?)\\s*$");
    private static final Pattern PEM_CERT = Pattern.compile("-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", Pattern.DOTALL);
    private final String openssl;

    public KeyExchangeInspection() { this(OPENSSL); }

    KeyExchangeInspection(String openssl) { this.openssl = openssl; }

    public KeyExchangeResponse inspect(ResolvedDestination destination, String javaLeafFingerprint) {
        List<ProbeObservation> observations = new ArrayList<>();
        for (int addressIndex = 0; addressIndex < destination.addresses().size(); addressIndex++) {
            InetAddress address = destination.addresses().get(addressIndex);
            for (int attempt = 1; attempt <= ATTEMPTS_PER_ADDRESS; attempt++) {
                ProbeObservation pq = run(destination.hostname(), address, addressIndex + 1, "A", attempt, true);
                observations.add(pq);
                ProbeObservation control = run(destination.hostname(), address, addressIndex + 1, "B", attempt, false);
                observations.add(control);
                ProbeObservation preference = run(destination.hostname(), address, addressIndex + 1, "D", attempt, false);
                observations.add(preference);
                // C only applies when this TLS 1.3 classical control could not complete.
                if (!control.success()) observations.add(run(destination.hostname(), address, addressIndex + 1, "C", attempt, false));
            }
        }

        List<ProbeObservation> pq = observations.stream().filter(o -> o.probe().equals("A")).toList();
        List<ProbeObservation> controls = observations.stream().filter(o -> o.probe().equals("B")).toList();
        List<ProbeObservation> fallbacks = observations.stream().filter(o -> o.probe().equals("C")).toList();
        List<ProbeObservation> preferences = observations.stream().filter(o -> o.probe().equals("D")).toList();
        String capabilityVerdict = classify(pq, controls, fallbacks);
        String verdict = classifyPreference(preferences);
        boolean opensslUnavailable = !observations.isEmpty()
                && observations.stream().allMatch(this::isOpenSslUnavailable);
        if (opensslUnavailable) {
            capabilityVerdict = "scanner_unavailable";
            verdict = "scanner_unavailable";
        }
        List<String> fingerprints = observations.stream().map(ProbeObservation::leafSha256)
                .filter(value -> value != null).distinct().toList();
        Boolean fingerprintMatches = javaLeafFingerprint == null || fingerprints.isEmpty() ? null
                : fingerprints.size() == 1 && normalizeFingerprint(javaLeafFingerprint).equals(fingerprints.get(0));
        if (Boolean.FALSE.equals(fingerprintMatches) || fingerprints.size() > 1) verdict = "mixed_inconclusive";
        return new KeyExchangeResponse(destination.hostname(), verdict, capabilityVerdict, fingerprintMatches,
                fingerprints, destination.addresses().size(), List.copyOf(observations));
    }

    private ProbeObservation run(String hostname, InetAddress address, int addressIndex, String probe, int attempt, boolean pq) {
        boolean tls12 = probe.equals("C");
        List<String> args = new ArrayList<>(List.of(openssl, "s_client", "-connect", connectTarget(address),
                "-servername", hostname, "-showcerts", "-no-interactive"));
        args.add(tls12 ? "-tls1_2" : "-tls1_3");
        args.add("-groups");
        args.add(pq ? "X25519MLKEM768" : tls12 ? "X25519:P-256:P-384"
                : probe.equals("D") ? "X25519MLKEM768:X25519:secp256r1:secp384r1"
                : "X25519:secp256r1:secp384r1");
        try {
            Process process = new ProcessBuilder(args).redirectErrorStream(true).start();
            CompletableFuture<String> outputFuture = CompletableFuture.supplyAsync(() -> {
                try { return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8); }
                catch (Exception exception) { return ""; }
            });
            process.getOutputStream().close();
            boolean completed = process.waitFor(PROCESS_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            if (!completed) {
                process.destroyForcibly();
                process.waitFor(1, TimeUnit.SECONDS);
                return new ProbeObservation(addressIndex, probe, attempt, false, null, null, "timeout");
            }
            String output = outputFuture.get(2, TimeUnit.SECONDS);
            String group = parseGroup(output);
            String fingerprint = parseFingerprint(output);
            boolean success = process.exitValue() == 0 && group != null;
            return new ProbeObservation(addressIndex, probe, attempt, success, group, fingerprint,
                    success ? null : compactFailure(output, probe));
        } catch (Exception exception) {
            if (exception instanceof java.io.IOException && exception.getMessage() != null
                    && exception.getMessage().contains("Cannot run program")) {
                return new ProbeObservation(addressIndex, probe, attempt, false, null, null,
                        "scanner:openssl_unavailable");
            }
            // Keep the process failure visible to the operator. ProcessBuilder launch
            // errors identify the configured executable, not the target address.
            String message = exception.getMessage();
            String detail = exception.getClass().getSimpleName();
            if (message != null && !message.isBlank()) {
                String safeMessage = message.replaceAll("\\[[0-9a-fA-F:%.]+]:443", "[target]:443")
                        .replaceAll("(?<![0-9])(?:\\d{1,3}\\.){3}\\d{1,3}:443", "[target]:443");
                detail += ": " + safeMessage.substring(0, Math.min(200, safeMessage.length()));
            }
            return new ProbeObservation(addressIndex, probe, attempt, false, null, null, detail);
        }
    }

    private String parseGroup(String output) {
        Matcher matcher = GROUP.matcher(output);
        if (!matcher.find()) return null;
        String group = matcher.group(1).trim();
        return group.isBlank() || group.equalsIgnoreCase("<NULL>") || group.equalsIgnoreCase("null")
                ? null : group;
    }

    private String parseFingerprint(String output) {
        Matcher matcher = PEM_CERT.matcher(output);
        if (!matcher.find()) return null;
        try {
            String pem = "-----BEGIN CERTIFICATE-----" + matcher.group(1) + "-----END CERTIFICATE-----";
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(certificate.getEncoded()));
        } catch (Exception ignored) { return null; }
    }

    private String classify(List<ProbeObservation> pq, List<ProbeObservation> controls,
            List<ProbeObservation> fallbacks) {
        // A network-level connect failure (for example an unavailable IPv6 route)
        // is not evidence that the remote TLS endpoint rejected a key exchange.
        pq = pq.stream().filter(o -> !isTransportFailure(o)).toList();
        controls = controls.stream().filter(o -> !isTransportFailure(o)).toList();
        fallbacks = fallbacks.stream().filter(o -> !isTransportFailure(o)).toList();
        boolean pqAny = pq.stream().anyMatch(ProbeObservation::success);
        boolean pqAll = !pq.isEmpty() && pq.stream().allMatch(ProbeObservation::success);
        boolean controlAny = controls.stream().anyMatch(ProbeObservation::success);
        boolean controlAll = !controls.isEmpty() && controls.stream().allMatch(ProbeObservation::success);
        boolean tls12Any = fallbacks.stream().anyMatch(ProbeObservation::success);
        boolean tls12All = !fallbacks.isEmpty() && fallbacks.stream().allMatch(ProbeObservation::success);
        if (pqAny && !pqAll || controlAny && !controlAll || tls12Any && !tls12All) return "mixed_inconclusive";
        if (pqAll) return "hybrid_supported";
        if (controlAll) return "classical_only";
        if (tls12Any && tls12All) return "tls12_only_hybrid_not_possible";
        if (pqAny || controlAny || tls12Any) return "mixed_inconclusive";
        return "unreachable";
    }

    private String classifyPreference(List<ProbeObservation> preferences) {
        List<ProbeObservation> observed = preferences.stream().filter(o -> !isTransportFailure(o)).toList();
        List<ProbeObservation> successful = observed.stream().filter(ProbeObservation::success).toList();
        if (successful.isEmpty()) {
            return observed.isEmpty() ? "unreachable" : "preference_probe_failed";
        }
        if (successful.size() != observed.size()) return "mixed_inconclusive";
        List<String> groups = successful.stream().map(ProbeObservation::negotiatedGroup)
                .map(group -> group == null ? "" : group.toUpperCase()).distinct().toList();
        if (groups.size() != 1) return "mixed_inconclusive";
        return groups.get(0).equals("X25519MLKEM768")
                ? "hybrid_negotiated_with_scanner_profile" : "classical_negotiated_with_scanner_profile";
    }

    private boolean isTransportFailure(ProbeObservation observation) {
        return observation.detail() != null && observation.detail().startsWith("connect:errno=");
    }

    private boolean isOpenSslUnavailable(ProbeObservation observation) {
        return observation.detail() != null && observation.detail().equals("scanner:openssl_unavailable");
    }

    private String connectTarget(InetAddress address) {
        return address instanceof Inet6Address ? "[" + address.getHostAddress() + "]:443" : address.getHostAddress() + ":443";
    }

    private String normalizeFingerprint(String fingerprint) { return fingerprint.replace(":", "").replace(" ", "").toUpperCase(); }

    private String compactFailure(String output, String probe) {
        String[] lines = output.lines().filter(line -> !line.contains("-----BEGIN") && !line.contains("-----END"))
                .map(String::trim).filter(line -> !line.isEmpty() && !line.matches("-{3,}"))
                .toArray(String[]::new);
        if (lines.length == 0) return probeFailureSummary(probe);
        for (int i = lines.length - 1; i >= 0; i--) {
            String line = lines[i];
            if (line.matches("(?i).*(alert|error|failed|failure|unsupported|no peer|no suitable|no protocols|wrong version|connect:errno).*")) {
                return line.substring(0, Math.min(180, line.length()));
            }
        }
        return probeFailureSummary(probe);
    }

    private String probeFailureSummary(String probe) {
        return switch (probe) {
            case "A" -> "Hybrid-only TLS 1.3 handshake did not complete";
            case "B" -> "Classical TLS 1.3 control handshake did not complete";
            case "C" -> "TLS 1.2 fallback handshake did not complete";
            case "D" -> "Mixed-offer TLS 1.3 handshake did not complete";
            default -> "TLS handshake did not complete";
        };
    }

    public record ProbeObservation(int addressIndex, String probe, int attempt, boolean success, String negotiatedGroup,
            String leafSha256, String detail) { }

    public record KeyExchangeResponse(String hostname, String verdict, String capabilityVerdict,
            Boolean javaOpenSslFingerprintMatches,
            List<String> opensslLeafSha256Fingerprints, int distinctAddressesObserved,
            List<ProbeObservation> probes) { }
}
