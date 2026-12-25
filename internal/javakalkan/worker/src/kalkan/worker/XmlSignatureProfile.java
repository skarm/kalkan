package kalkan.worker;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/** Admission and postconditions for an append. Indices are in DOM order, starting at zero. */
enum XmlSignatureProfile {
    XML,
    WSSE;

    record Placement(Element parent, List<String> originalValues) {
        int previous() {
            return originalValues.size();
        }

        int insertedIndex(XmlDocument document, Element inserted) throws Failure {
            List<Element> signatures = document.signatures();
            int index = signatures.indexOf(inserted);
            if (index < 0 || signatures.size() != previous() + 1
                    || inserted.getParentNode() != parent) {
                throw new Failure(Failure.CRYPTO_ERROR, "Incorrect XML signature insertion");
            }
            return index;
        }
    }

    Placement prepare(XmlDocument document, String id, String name, String namespace)
            throws Failure {
        if (!"1.0".equals(document.dom().getXmlVersion())) {
            throw new Failure(Failure.UNSUPPORTED, "Signing requires XML 1.0");
        }
        if (this == XML && document.isSOAP()) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Use SignWSSE for a SOAP Envelope");
        }
        int count = document.signatureCount();
        if (count >= Wire.MAX_CERTIFICATES || this == WSSE && count != 0) {
            throw new Failure(Failure.UNSUPPORTED, "Cannot append another XML signature");
        }
        Element target = document.signingTarget(id);
        Element parent = this == WSSE
                ? document.securityHeader(target, id)
                : document.signatureParent(name, namespace);
        requireOutsideSignature(parent);
        requireOutsideSignature(target);
        List<String> original = new ArrayList<>(count);
        if (count > 0) {
            for (Element signature : document.signatures()) {
                if (signature.getElementsByTagNameNS(XmlDocument.DS, "Signature").getLength() != 0) {
                    throw new Failure(Failure.UNSUPPORTED, "Nested XML signatures are unsupported");
                }
                checkReplyAttributes(signature);
                original.add(signatureValue(signature));
            }
        }
        return new Placement(parent, List.copyOf(original));
    }

    // Reject ambiguous attributes before signing, while the error is recoverable.
    private static void checkReplyAttributes(Element signature) throws Failure {
        Element info = XmlDocument.one(signature, XmlDocument.DS, "SignedInfo");
        requireAttribute(XmlDocument.one(info, XmlDocument.DS, "CanonicalizationMethod"), "Algorithm");
        requireAttribute(XmlDocument.one(info, XmlDocument.DS, "SignatureMethod"), "Algorithm");
        for (Element ref : XmlDocument.children(info, XmlDocument.DS, "Reference")) {
            requireAttribute(ref, "URI");
            requireAttribute(XmlDocument.one(ref, XmlDocument.DS, "DigestMethod"), "Algorithm");
        }
    }

    private static void requireAttribute(Element element, String name) throws Failure {
        if (!element.hasAttributeNS(null, name)) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Missing XML signature attribute " + name);
        }
        for (int i = 0; i < element.getAttributes().getLength(); i++) {
            Node attr = element.getAttributes().item(i);
            if (name.equals(attr.getLocalName()) && attr.getNamespaceURI() != null
                    && !XMLConstants.XMLNS_ATTRIBUTE_NS_URI.equals(attr.getNamespaceURI())) {
                throw new Failure(Failure.INVALID_ARGUMENT, "Ambiguous XML signature attribute " + name);
            }
        }
    }

    private static void requireOutsideSignature(Element element) throws Failure {
        for (Node node = element; node != null; node = node.getParentNode()) {
            if (XmlDocument.DS.equals(node.getNamespaceURI())
                    && "Signature".equals(node.getLocalName())) {
                throw new Failure(Failure.INVALID_ARGUMENT, "Cannot sign inside another Signature");
            }
        }
    }

    private static String signatureValue(Element signature) throws Failure {
        return XmlDocument.one(signature, XmlDocument.DS, "SignatureValue").getTextContent();
    }

    // Reparse the bytes being released. Existing signers must be resolvable from
    // their own KeyInfo, without borrowing the current signing key or its alias.
    static void verifyResult(byte[] encoded, Placement placement, int inserted, X509Certificate expected)
            throws Exception {
        XmlDocument document = XmlDocument.parse(encoded);
        List<Element> signatures = document.signatures();
        if (signatures.size() != placement.previous() + 1) {
            throw new Failure(Failure.CRYPTO_ERROR, "Unexpected XML signature count");
        }
        for (int i = 0; i < signatures.size(); i++) {
            Element element = signatures.get(i);
            if (i != inserted) {
                int originalIndex = i < inserted ? i : i - 1;
                if (!signatureValue(element).equals(placement.originalValues().get(originalIndex))) {
                    throw new Failure(Failure.UNSUPPORTED, "Serialization changed a previous signature");
                }
            }
            XmlSignatures.checkStructure(element, document);
            List<X509Certificate> candidates = XmlSignatures.embeddedCertificates(element, document);
            X509Certificate signer;
            try {
                signer = XmlSignatures.verifyCryptography(element, candidates);
            } catch (Exception error) {
                throw new Failure(
                        i == inserted ? Failure.CRYPTO_ERROR : Failure.UNSUPPORTED,
                        "Cannot verify the serialized XML signature using its embedded certificate");
            }
            if (i == inserted && !expected.equals(signer)) {
                throw new Failure(Failure.CRYPTO_ERROR, "Unexpected XML signing certificate");
            }
        }
    }
}
