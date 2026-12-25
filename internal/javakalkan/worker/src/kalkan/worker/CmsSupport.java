package kalkan.worker;

import static kalkan.worker.CryptoSupport.PROVIDER;
import static kalkan.worker.Failure.CRYPTO_ERROR;
import static kalkan.worker.Failure.INVALID_ARGUMENT;

import kz.gov.pki.kalkan.asn1.ASN1EncodableVector;
import kz.gov.pki.kalkan.asn1.ASN1InputStream;
import kz.gov.pki.kalkan.asn1.ASN1OctetString;
import kz.gov.pki.kalkan.asn1.ASN1Set;
import kz.gov.pki.kalkan.asn1.DERObject;
import kz.gov.pki.kalkan.asn1.DERObjectIdentifier;
import kz.gov.pki.kalkan.asn1.cms.Attribute;
import kz.gov.pki.kalkan.asn1.cms.AttributeTable;
import kz.gov.pki.kalkan.asn1.cms.CMSAttributes;
import kz.gov.pki.kalkan.asn1.cms.CMSObjectIdentifiers;
import kz.gov.pki.kalkan.asn1.cms.ContentInfo;
import kz.gov.pki.kalkan.asn1.cms.SignedData;
import kz.gov.pki.kalkan.asn1.cms.SignerInfo;
import kz.gov.pki.kalkan.asn1.x509.Time;
import kz.gov.pki.kalkan.jce.provider.cms.CMSException;
import kz.gov.pki.kalkan.jce.provider.cms.CMSProcessableByteArray;
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedData;
import kz.gov.pki.kalkan.jce.provider.cms.SignerInformation;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** CMS parsing and signer checks shared by document signatures and timestamp tokens. */
final class CmsSupport {
    private CmsSupport() {}

    record ParsedCMS(SignedData signed, CMSSignedData cms, List<SignerInformation> signers,
                     List<X509Certificate> embedded) {}

    static ParsedCMS metadata(byte[] encoded) throws Exception {
        return parseSignedData(encoded, null, false);
    }

    // A null payload is reserved for metadata, which accepts either content form.
    static ParsedCMS parseSignedData(byte[] encoded, byte[] payload, boolean detached)
            throws Exception {
        try (ASN1InputStream input = new ASN1InputStream(encoded)) {
            ContentInfo content = ContentInfo.getInstance(input.readObject());
            if (content == null || input.readObject() != null
                    || !CMSObjectIdentifiers.signedData.equals(content.getContentType())
                    || content.getContent() == null) {
                throw new Failure(
                        INVALID_ARGUMENT,
                        "Input must contain exactly one CMS SignedData container");
            }
            SignedData signed = SignedData.getInstance(content.getContent());
            if (signed.getEncapContentInfo() == null || signed.getSignerInfos() == null) {
                throw new Failure(INVALID_ARGUMENT, "Incomplete CMS SignedData");
            }
            var contentBytes = signed.getEncapContentInfo().getContent();
            if (contentBytes != null && !(contentBytes.getDERObject() instanceof ASN1OctetString)) {
                throw new Failure(INVALID_ARGUMENT, "CMS eContent must be an OCTET STRING");
            }
            if (payload != null && detached == (contentBytes != null)) {
                throw new Failure(INVALID_ARGUMENT, "Detached flag does not match the CMS container");
            }
            CMSSignedData cms = detached
                    ? new CMSSignedData(new CMSProcessableByteArray(payload), content)
                    : new CMSSignedData(content);
            return new ParsedCMS(signed, cms, orderedSigners(cms, signed), embeddedCertificates(cms));
        } catch (IOException | RuntimeException error) {
            // The provider uses unchecked exceptions for malformed ASN.1 sequences.
            throw new Failure(INVALID_ARGUMENT, "Malformed CMS SignedData");
        }
    }

    static byte[] attachedContent(CMSSignedData cms) throws Exception {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        cms.getSignedContent().write(content);
        return content.toByteArray();
    }

    private static List<X509Certificate> embeddedCertificates(CMSSignedData cms) throws Exception {
        List<X509Certificate> certificates = new ArrayList<>();
        // The SDK decodes both certificate and CRL choices lazily, after SignedData.
        // Keep provider setup and signature verification outside this error mapping.
        try {
            for (Object entry :
                    cms.getCertificatesAndCRLs("Collection", PROVIDER).getCertificates(null)) {
                certificates.add((X509Certificate) entry);
            }
        } catch (CMSException | IllegalArgumentException | ClassCastException error) {
            throw new Failure(INVALID_ARGUMENT, "Malformed CMS certificate or CRL");
        }
        return certificates;
    }

    static List<X509Certificate> availableCertificates(
            CertificateValidation validation, ParsedCMS parsed) throws Exception {
        Set<X509Certificate> certificates = new LinkedHashSet<>(validation.availableCertificates());
        if (parsed != null) {
            certificates.addAll(parsed.embedded());
        }
        return new ArrayList<>(certificates);
    }

    static X509Certificate signerCertificate(
            SignerInformation signer, List<X509Certificate> available) throws Failure {
        X509Certificate match = null;
        for (X509Certificate candidate : available) {
            if (!signer.getSID().match(candidate)) {
                continue;
            }
            if (match != null && !match.equals(candidate)) {
                throw new Failure(
                        CRYPTO_ERROR, "CMS signer identifier matches multiple certificates");
            }
            match = candidate;
        }
        if (match == null) {
            throw new Failure(CRYPTO_ERROR, "CMS signer certificate is unavailable");
        }
        return match;
    }

    private static List<SignerInformation> orderedSigners(CMSSignedData cms, SignedData signed)
            throws Exception {
        // The SDK returns signers through a HashMap; certificate IDs follow wire order.
        Map<SignerInfo, ArrayDeque<SignerInformation>> indexed = new HashMap<>();
        for (Object entry : cms.getSignerInfos().getSigners()) {
            SignerInformation signer = (SignerInformation) entry;
            indexed.computeIfAbsent(signer.toSignerInfo(), ignored -> new ArrayDeque<>())
                    .add(signer);
        }

        ASN1Set encodedSigners = signed.getSignerInfos();
        List<SignerInformation> ordered = new ArrayList<>();
        for (int index = 0; index < encodedSigners.size(); index++) {
            SignerInfo signer = SignerInfo.getInstance(encodedSigners.getObjectAt(index));
            ArrayDeque<SignerInformation> matches = indexed.get(signer);
            if (matches == null || matches.isEmpty()) {
                throw new Failure(CRYPTO_ERROR, "CMS signer list is inconsistent");
            }
            ordered.add(matches.removeFirst());
        }
        return ordered;
    }

    static void validateSignedAttributes(SignerInformation signer, String contentType)
            throws Exception {
        rejectUnsignedContentAttributes(signer.getUnsignedAttributes());

        AttributeTable attributes = signer.getSignedAttributes();
        if (attributes == null) {
            if (!CMSObjectIdentifiers.data.getId().equals(contentType)) {
                throw new Failure(
                        CRYPTO_ERROR, "CMS content other than id-data requires signed attributes");
            }
            return;
        }

        Attribute digest = singleAttribute(attributes, CMSAttributes.messageDigest, true);
        // Require the RFC 5652 OCTET STRING type: the provider skips the content
        // hash comparison for other ASN.1 value types.
        if (!(digest.getAttrValues().getObjectAt(0).getDERObject() instanceof ASN1OctetString)) {
            throw new Failure(CRYPTO_ERROR, "CMS messageDigest must be an OCTET STRING");
        }

        Attribute type = singleAttribute(attributes, CMSAttributes.contentType, true);
        DERObject value = type.getAttrValues().getObjectAt(0).getDERObject();
        if (!(value instanceof DERObjectIdentifier identifier)
                || !identifier.getId().equals(contentType)) {
            throw new Failure(
                    CRYPTO_ERROR, "CMS contentType must match the encapsulated content type");
        }

        Attribute signingTime = singleAttribute(attributes, CMSAttributes.signingTime, false);
        if (signingTime != null) {
            Time.getInstance(signingTime.getAttrValues().getObjectAt(0)).getDate();
        }
        if (attributes.getAll(CMSAttributes.counterSignature).size() != 0) {
            throw new Failure(CRYPTO_ERROR, "CMS countersignatures must be unsigned attributes");
        }
    }

    private static void rejectUnsignedContentAttributes(AttributeTable attributes) throws Failure {
        if (attributes == null) {
            return;
        }
        if (attributes.getAll(CMSAttributes.contentType).size() != 0
                || attributes.getAll(CMSAttributes.messageDigest).size() != 0
                || attributes.getAll(CMSAttributes.signingTime).size() != 0) {
            throw new Failure(
                    CRYPTO_ERROR,
                    "CMS content type, message digest and signing time must be signed attributes");
        }
    }

    private static Attribute singleAttribute(
            AttributeTable attributes, DERObjectIdentifier oid, boolean required) throws Failure {
        ASN1EncodableVector matches = attributes.getAll(oid);
        if (matches.size() == 0 && !required) {
            return null;
        }
        if (matches.size() != 1) {
            throw new Failure(
                    CRYPTO_ERROR, "CMS signed attribute is missing or duplicated: " + oid.getId());
        }

        Attribute attribute = Attribute.getInstance(matches.get(0));
        if (attribute.getAttrValues().size() != 1) {
            throw new Failure(
                    CRYPTO_ERROR,
                    "CMS signed attribute must have exactly one value: " + oid.getId());
        }
        return attribute;
    }
}
