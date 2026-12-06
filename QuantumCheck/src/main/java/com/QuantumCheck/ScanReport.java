package com.QuantumCheck;

import java.util.List;

/** User-facing rules report built from the certificate and key-exchange observations. */
public class ScanReport {
    public ScanReportResponse create(CertificateInspection.CertificateInspectionResponse certificates,
            KeyExchangeInspection.KeyExchangeResponse keyExchange) {
        CertificateInspection.CertificateMetadata leaf = certificates.certificates().stream()
                .filter(certificate -> certificate.position().equals("leaf")).findFirst().orElse(null);

        Finding chain = chainFinding(certificates);
        Finding leafKey = leafKeyFinding(certificates, leaf);
        Finding exchange = exchangeFinding(keyExchange);
        return new ScanReportResponse(certificates.hostname(), certificates.distinctAddressesObserved(),
                List.of(chain, leafKey, exchange), certificates, keyExchange,
                "These are point-in-time observations and may differ by client, region, CDN, load balancer, and backend.");
    }

    private Finding chainFinding(CertificateInspection.CertificateInspectionResponse response) {
        if (!response.chainStatus().equals("chain_obtained"))
            return new Finding("certificate_chain", "inconclusive", "Certificate chain unavailable",
                    "We could not obtain the certificate chain this server presented.");
        if (response.presentedChainContainsEcdsaP256CaKey())
            return new Finding("certificate_chain", "p256_ca_key_present", "P-256 CA key found",
                    "Based on the chain this server presented, a non-leaf certificate uses an ECDSA P-256 public key. " +
                    "Chrome plans to distrust P-256 CA keys from March 15, 2027. Chrome may build a different path, " +
                    "for example through cross-signed intermediates, so this is an indicator and cannot guarantee Chrome's outcome.");
        return new Finding("certificate_chain", "no_p256_ca_key_observed", "No P-256 CA key observed",
                "Based on the chain this server presented, we did not find an ECDSA P-256 public key on a non-leaf certificate.");
    }

    private Finding leafKeyFinding(CertificateInspection.CertificateInspectionResponse response,
            CertificateInspection.CertificateMetadata leaf) {
        if (!response.chainStatus().equals("chain_obtained") || leaf == null)
            return new Finding("server_leaf_key", "inconclusive", "Server key unavailable",
                    "We could not inspect the server leaf certificate's public key.");
        String detail = "Observed " + leaf.publicKeyAlgorithm() +
                (leaf.curve() == null ? "" : " (" + leaf.curve() + ")") +
                (leaf.rsaModulusBits() == null ? "" : " (" + leaf.rsaModulusBits() + " bits)") + ".";
        return new Finding("server_leaf_key", "observed", "Server key observed", detail);
    }

    private Finding exchangeFinding(KeyExchangeInspection.KeyExchangeResponse response) {
        String verdict = response.verdict();
        if (verdict.equals("scanner_unavailable"))
            return new Finding("key_exchange", verdict, "Scanner could not run key exchange probes",
                    "The scanner's OpenSSL runtime is unavailable, so key exchange could not be assessed. This is a scanner setup issue, not a result about the host.");
        if (verdict.equals("mixed_inconclusive"))
            return new Finding("key_exchange", verdict, "Mixed / inconclusive",
                    "We saw different results from different servers behind this domain (common with CDNs and load balancers). These results may not apply to every visitor.");
        if (verdict.equals("hybrid_negotiated_with_scanner_profile"))
            return new Finding("key_exchange", verdict, "Hybrid negotiated with this scanner profile",
                    "The mixed-offer scanner probe negotiated a hybrid key exchange. This describes this scanner profile, not a universal browser or default-client result.");
        if (verdict.equals("classical_negotiated_with_scanner_profile"))
            return new Finding("key_exchange", verdict, "Classical negotiated with this scanner profile",
                    "The mixed-offer scanner probe negotiated a classical key exchange. This describes this scanner profile, not a universal browser or default-client result.");
        if (verdict.equals("unreachable"))
            return new Finding("key_exchange", verdict, "Could not complete handshake",
                    "The scanner could not complete the required TLS handshakes.");
        return new Finding("key_exchange", verdict, verdict.replace('_', ' '),
                "Capability probes: " + response.capabilityVerdict().replace('_', ' ') + ". The selected group is specific to the scanner's offered groups.");
    }

    public record Finding(String id, String status, String title, String explanation) { }
    public record ScanReportResponse(String hostname, int distinctAddressesObserved, List<Finding> findings,
            CertificateInspection.CertificateInspectionResponse certificates,
            KeyExchangeInspection.KeyExchangeResponse keyExchange, String observationNotice) { }
}
