package kalkan.worker;

import static kalkan.worker.CryptoSupport.PROVIDER;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/** Shared boundary for one DER certificate after transport decoding. */
final class CertificateParser {
    private CertificateParser() {}

    static X509Certificate parse(byte[] der) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509", PROVIDER);
        ByteArrayInputStream input = new ByteArrayInputStream(der);
        try {
            if (factory.generateCertificate(input) instanceof X509Certificate certificate
                    && input.available() == 0
                    && Arrays.equals(certificate.getEncoded(), der)) {
                return certificate;
            }
        } catch (CertificateException | RuntimeException error) {
            // Providers can report malformed ASN.1 through unchecked exceptions.
            throw new Failure(Failure.INVALID_ARGUMENT, "Invalid X.509 certificate");
        }
        throw new Failure(Failure.INVALID_ARGUMENT, "Expected a single DER certificate");
    }
}
