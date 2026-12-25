package kalkan.worker;

import static kalkan.worker.Arguments.utf8;
import static kalkan.worker.CryptoSupport.checkSigningUsage;
import static kalkan.worker.XmlSignatures.ENVELOPED;
import static kalkan.worker.XmlSignatures.EXCLUSIVE;

import kz.gov.pki.kalkan.xmldsig.KncaXS;

import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.transforms.Transforms;
import org.w3c.dom.Element;

import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

/** Optional Santuario XML/WSSE operations, compiled only with explicit XML dependencies. */
final class XmlOperations implements XmlSupport {
    private final KeyStoreState keys;
    private final CertificateValidation validation;

    private record SignedDocument(byte[] xml, int previous, int inserted) {}

    private record SignRequest(
            String alias,
            byte[] xml,
            String nodeID,
            String parentName,
            String parentNamespace,
            String canonicalization,
            boolean skipCertificateTime,
            XmlSignatureProfile profile) {}

    XmlOperations(KeyStoreState keys, CertificateValidation validation) {
        KncaXS.loadXMLSecurity();
        this.keys = keys;
        this.validation = validation;
    }

    @Override
    public byte[][] dispatch(int opcode, byte[][] args) throws Exception {
        if (opcode == Wire.GetCertFromXML.CODE) {
            return exportCertificates(Wire.GetCertFromXML.decode(args));
        }
        if (opcode == Wire.SignXML.CODE) {
            SignedDocument result = signXML(Wire.SignXML.decode(args));
            return new Wire.SignXMLReply(
                            result.xml(),
                            Integer.toString(result.previous()),
                            Integer.toString(result.inserted()))
                    .encode();
        }
        return new byte[][] {
            switch (opcode) {
                case Wire.VerifyXML.CODE -> verifyXML(Wire.VerifyXML.decode(args));
                case Wire.SignWSSE.CODE -> signWSSE(Wire.SignWSSE.decode(args)).xml();
                case Wire.GetSigAlgFromXML.CODE -> signatureAlgorithm(Wire.GetSigAlgFromXML.decode(args));
                default -> throw new Failure(Failure.UNSUPPORTED, "Unsupported XML operation");
            }
        };
    }

    private SignedDocument signXML(Wire.SignXML input) throws Exception {
        return sign(
                new SignRequest(
                        input.Alias(),
                        input.XML(),
                        input.NodeID(),
                        input.Parent(),
                        input.Namespace(),
                        canonical(input.Canonicalization()),
                        input.SkipTime(),
                        XmlSignatureProfile.XML));
    }

    private byte[] verifyXML(Wire.VerifyXML input) throws Exception {
        canonical(input.Canonicalization());
        return verify(input.Alias(), input.XML(), input.SkipTime());
    }

    private SignedDocument signWSSE(Wire.SignWSSE input) throws Exception {
        return sign(
                new SignRequest(
                        input.Alias(),
                        input.XML(),
                        input.NodeID(),
                        "",
                        "",
                        canonical(input.Canonicalization()),
                        input.SkipTime(),
                        XmlSignatureProfile.WSSE));
    }

    private static byte[][] exportCertificates(Wire.GetCertFromXML input) throws Exception {
        XmlDocument document = XmlDocument.parse(input.XML());
        List<Element> signatures = document.signatures();
        if (signatures.size() > Wire.MAX_CERTIFICATES) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Too many XML signers");
        }
        byte[][] result = new byte[signatures.size()][];
        for (int i = 0; i < result.length; i++) {
            result[i] = XmlSignatures.extractCertificate(signatures.get(i), document).getEncoded();
        }
        return result;
    }

    private static byte[] signatureAlgorithm(Wire.GetSigAlgFromXML input) throws Exception {
        return utf8(XmlSignatures.describeAlgorithm(input.XML()));
    }

    private SignedDocument sign(SignRequest request) throws Exception {
        XmlDocument document = XmlDocument.parse(request.xml());
        XmlSignatureProfile.Placement placement =
                request.profile().prepare(
                        document, request.nodeID(), request.parentName(), request.parentNamespace());
        KeyStoreState.KeyEntry key = keys.key(request.alias());
        if (!request.skipCertificateTime()) {
            key.certificate.checkValidity();
        }
        checkSigningUsage(key.certificate);
        XMLSignature signature = createSignature(document, placement.parent(), key.certificate, request);
        signature.sign(key.key);
        int inserted = placement.insertedIndex(document, signature.getElement());
        byte[] result = document.serialize();
        XmlSignatureProfile.verifyResult(result, placement, inserted, key.certificate);
        return new SignedDocument(result, placement.previous(), inserted);
    }

    private static XMLSignature createSignature(
            XmlDocument document, Element parent, X509Certificate certificate, SignRequest request)
            throws Exception {
        XmlSignatures.SigningAlgorithms algorithms = XmlSignatures.signingAlgorithms(certificate);
        XMLSignature signature =
                new XMLSignature(
                        document.dom(), "", algorithms.signatureURI(), request.canonicalization());
        parent.appendChild(signature.getElement());
        Transforms transforms = new Transforms(document.dom());
        if (request.profile() == XmlSignatureProfile.XML) {
            transforms.addTransform(ENVELOPED);
        }
        // The SOAP verifier permits only exclusive canonicalization on the Body
        // reference. The request controls SignedInfo canonicalization.
        transforms.addTransform(
                request.profile() == XmlSignatureProfile.WSSE ? EXCLUSIVE : request.canonicalization());
        String reference = request.nodeID().isEmpty() ? "" : "#" + request.nodeID();
        signature.addDocument(reference, transforms, algorithms.digestURI());
        if (request.profile() == XmlSignatureProfile.WSSE) {
            XmlSignatures.addWSSECertificate(signature, certificate);
        } else {
            signature.addKeyInfo(certificate);
        }
        return signature;
    }

    private byte[] verify(String alias, byte[] encoded, boolean skipTime) throws Exception {
        XmlDocument document = XmlDocument.parse(encoded);
        List<Element> signatures = document.signatures();
        List<X509Certificate> available = validation.availableCertificates();
        for (Element element : signatures) {
            available.addAll(XmlSignatures.embeddedCertificates(element, document));
        }
        for (Element element : signatures) {
            XmlSignatures.checkStructure(element, document);
            List<X509Certificate> candidates =
                    XmlSignatures.embeddedCertificates(element, document);
            if (!alias.isEmpty()) {
                candidates.add(keys.key(alias).certificate);
            }
            X509Certificate signer = XmlSignatures.verifyCryptography(element, candidates);
            if (!skipTime) {
                signer.checkValidity();
            }
            checkSigningUsage(signer);
            validation.checkRevocation(
                    validation.validateChain(
                            signer,
                            available,
                            skipTime,
                            new Date(),
                            "XML/WS-Security signer certificate"));
        }
        return utf8(
                "Verify XML - OK; signatures="
                        + signatures.size()
                        + "; trust chain=OK; certificate time="
                        + (skipTime ? "skipped" : "checked")
                        + "; revocation="
                        + validation.revocationDiagnostic());
    }

    private static String canonical(int flags) throws Failure {
        return XmlSignatures.canonicalization(flags);
    }
}
