package kalkan.worker;

import java.security.cert.Certificate;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/** Only certificates below the selected trust anchor require revocation checks. */
record ValidatedChain(List<X509Certificate> certificates, X509Certificate trustAnchor) {
    ValidatedChain {
        certificates = List.copyOf(certificates);
        if (certificates.contains(trustAnchor)) {
            throw new IllegalArgumentException("Trust anchor repeated in certificate path");
        }
    }

    static ValidatedChain from(PKIXCertPathBuilderResult result) {
        X509Certificate anchor = result.getTrustAnchor().getTrustedCert();
        List<X509Certificate> path = new ArrayList<>();
        for (Certificate value : result.getCertPath().getCertificates()) {
            X509Certificate certificate = value instanceof CertificateWithoutTimeCheck wrapper
                    ? wrapper.unwrap() : (X509Certificate) value;
            if (anchor.equals(certificate)) {
                break;
            }
            path.add(certificate);
        }
        return new ValidatedChain(path, anchor);
    }

    X509Certificate issuer(int index) {
        return index + 1 == certificates.size() ? trustAnchor : certificates.get(index + 1);
    }
}
