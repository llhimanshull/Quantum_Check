package com.QuantumCheck;

import org.springframework.http.HttpStatus;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/hostname")
public class HostnameController {
    private final HostnameNormalizer normalizer = new HostnameNormalizer();
    private final DestinationResolver resolver = new DestinationResolver(normalizer);
    private final CertificateInspection certificateInspection = new CertificateInspection();
    private final KeyExchangeInspection keyExchangeInspection = new KeyExchangeInspection();
    private final ScanReport scanReport = new ScanReport();
    private final ScanReportCache reportCache;

    public HostnameController(ScanReportCache reportCache) {
        this.reportCache = reportCache;
    }

    @PostMapping("/normalize")
    public HostnameResponse normalize(@RequestBody(required = false) HostnameRequest request) {
        if (request == null || request.hostname() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hostname is required");
        }
        try {
            return new HostnameResponse(normalizer.normalize(request.hostname()), null);
        } catch (IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage());
        }
    }

    @PostMapping("/resolve")
    public HostnameResponse resolve(@RequestBody(required = false) HostnameRequest request) {
        if (request == null || request.hostname() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hostname is required");
        }
        try {
            ResolvedDestination destination = resolver.resolve(request.hostname());
            return new HostnameResponse(destination.hostname(), destination.addresses().size());
        } catch (IllegalArgumentException | DestinationException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage());
        }
    }

    @PostMapping("/certificates/inspect")
    public CertificateInspection.CertificateInspectionResponse inspectCertificates(
            @RequestBody(required = false) HostnameRequest request) {
        if (request == null || request.hostname() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hostname is required");
        }
        try {
            ResolvedDestination destination = resolver.resolve(request.hostname());
            return certificateInspection.inspect(destination);
        } catch (IllegalArgumentException | DestinationException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage());
        }
    }

    @PostMapping("/key-exchange/inspect")
    public KeyExchangeInspection.KeyExchangeResponse inspectKeyExchange(
            @RequestBody(required = false) HostnameRequest request) {
        if (request == null || request.hostname() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hostname is required");
        }
        try {
            ResolvedDestination destination = resolver.resolve(request.hostname());
            CertificateInspection.CertificateInspectionResponse chain = certificateInspection.inspect(destination);
            String javaLeafFingerprint = chain.certificates().stream()
                    .filter(certificate -> certificate.position().equals("leaf"))
                    .map(CertificateInspection.CertificateMetadata::sha256Fingerprint)
                    .findFirst().orElse(null);
            return keyExchangeInspection.inspect(destination, javaLeafFingerprint);
        } catch (IllegalArgumentException | DestinationException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage());
        }
    }

    @PostMapping("/report/inspect")
    public ScanReport.ScanReportResponse inspectReport(
            @RequestBody(required = false) HostnameRequest request, HttpServletResponse response) {
        if (request == null || request.hostname() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hostname is required");
        }
        try {
            String hostname = normalizer.normalize(request.hostname());
            ScanReport.ScanReportResponse cached = reportCache.get(hostname);
            if (cached != null) {
                response.setHeader("X-Scan-Cache", "HIT");
                return cached;
            }
            ResolvedDestination destination = resolver.resolve(request.hostname());
            CertificateInspection.CertificateInspectionResponse certificates = certificateInspection.inspect(destination);
            String javaLeafFingerprint = certificates.certificates().stream()
                    .filter(certificate -> certificate.position().equals("leaf"))
                    .map(CertificateInspection.CertificateMetadata::sha256Fingerprint)
                    .findFirst().orElse(null);
            KeyExchangeInspection.KeyExchangeResponse keyExchange =
                    keyExchangeInspection.inspect(destination, javaLeafFingerprint);
            ScanReport.ScanReportResponse result = scanReport.create(certificates, keyExchange);
            reportCache.put(destination.hostname(), result);
            response.setHeader("X-Scan-Cache", "MISS");
            return result;
        } catch (IllegalArgumentException | DestinationException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, exception.getMessage());
        }
    }
}
