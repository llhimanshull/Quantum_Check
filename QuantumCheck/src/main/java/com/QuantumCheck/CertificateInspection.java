package com.QuantumCheck;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.security.interfaces.ECKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.AlgorithmParameters;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Captures the certificate chain a server presents, independent of PKI trust. */
public class CertificateInspection {
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 10_000;

    public CertificateInspectionResponse inspect(ResolvedDestination destination) {
        List<CertificateMetadata> certificates = new ArrayList<>();
        String failure = "Could not complete TLS handshake";
        for (InetAddress address : destination.addresses()) {
            try (SSLSocket socket = openSocket(destination.hostname(), address)) {
                socket.startHandshake();
                Certificate[] peerChain = socket.getSession().getPeerCertificates();
                for (int i = 0; i < peerChain.length; i++) {
                    if (peerChain[i] instanceof X509Certificate certificate) {
                        certificates.add(metadata(certificate, i));
                    }
                }
                if (!certificates.isEmpty()) {
                    boolean p256Ca = certificates.stream().skip(1)
                            .anyMatch(CertificateMetadata::ecdsaP256PublicKey);
                    return new CertificateInspectionResponse(destination.hostname(), "chain_obtained",
                            certificates, p256Ca, destination.addresses().size(), null);
                }
                failure = "TLS handshake completed but no X.509 certificate chain was available";
            } catch (Exception exception) {
                // Try the other already-validated addresses; never resolve the hostname again.
                failure = "Could not obtain a certificate chain from the validated addresses";
            }
        }
        return new CertificateInspectionResponse(destination.hostname(), "chain_unavailable",
                List.of(), false, destination.addresses().size(), failure);
    }

    private SSLSocket openSocket(String hostname, InetAddress address) throws Exception {
        TrustManager permissive = new X509TrustManager() {
            @Override public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType) { }
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType) { }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[]{permissive}, null);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
        try {
            socket.connect(new InetSocketAddress(address, 443), CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(READ_TIMEOUT_MS);
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setServerNames(List.of(new SNIHostName(hostname)));
            socket.setSSLParameters(parameters);
            return socket;
        } catch (Exception exception) {
            socket.close();
            throw exception;
        }
    }

    private CertificateMetadata metadata(X509Certificate certificate, int position) {
        PublicKey key = certificate.getPublicKey();
        String algorithm = key.getAlgorithm();
        String curve = null;
        Integer rsaBits = null;
        boolean p256 = false;
        if (key instanceof ECKey ecKey) {
            curve = curveName(ecKey.getParams());
            p256 = isP256(ecKey.getParams());
        } else if (key instanceof java.security.interfaces.RSAKey rsaKey) {
            rsaBits = rsaKey.getModulus().bitLength();
        }
        return new CertificateMetadata(position == 0 ? "leaf" : "non_leaf_peer_certificate",
                certificate.getSubjectX500Principal().getName(), certificate.getIssuerX500Principal().getName(),
                certificate.getNotBefore().toInstant(), certificate.getNotAfter().toInstant(),
                algorithm, curve, rsaBits, certificate.getSigAlgName(), p256, fingerprint(certificate));
    }

    private String fingerprint(X509Certificate certificate) {
        try {
            return HexFormat.of().withUpperCase().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (GeneralSecurityException exception) { return null; }
    }

    private boolean isP256(ECParameterSpec actual) {
        if (actual == null) return false;
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec expected = parameters.getParameterSpec(ECParameterSpec.class);
            return actual.getCurve().equals(expected.getCurve())
                    && actual.getGenerator().equals(expected.getGenerator())
                    && actual.getOrder().equals(expected.getOrder())
                    && actual.getCofactor() == expected.getCofactor();
        } catch (GeneralSecurityException exception) {
            return false;
        }
    }

    private String curveName(ECParameterSpec params) {
        if (params == null) return "unknown";
        if (isP256(params)) return "secp256r1 (P-256)";
        return "EC (" + params.getCurve().getField().getFieldSize() + "-bit field)";
    }

    public record CertificateMetadata(String position, String subject, String issuer,
            Instant validFrom, Instant validUntil, String publicKeyAlgorithm, String curve,
            Integer rsaModulusBits, String signatureAlgorithm, boolean ecdsaP256PublicKey,
            String sha256Fingerprint) { }

    public record CertificateInspectionResponse(String hostname, String chainStatus,
            List<CertificateMetadata> certificates, boolean presentedChainContainsEcdsaP256CaKey,
            int distinctAddressesObserved, String detail) { }
}
