package kalkan.worker;

import static kalkan.worker.Arguments.utf8;
import static kalkan.worker.CryptoSupport.PROVIDER;
import static kalkan.worker.CryptoSupport.hashName;

import kz.gov.pki.kalkan.jce.provider.KalkanProvider;

import java.security.MessageDigest;
import java.security.Security;
import java.util.Date;

/** Routes protocol operations to session-owned keys, trust policy, CMS and optional XML. */
final class Session {
    private static final byte[][] NO_FIELDS = new byte[0][];

    private final Protocol transport;
    private final KeyStoreState keys = new KeyStoreState();
    private final CertificateValidation validation;
    private final CmsOperations cms;
    private final boolean xmlEnabled;
    private XmlSupport xml;

    static Session open(Protocol transport, boolean xmlEnabled) {
        Security.addProvider(new KalkanProvider());
        return new Session(transport, xmlEnabled);
    }

    private Session(Protocol transport, boolean xmlEnabled) {
        this.transport = transport;
        validation = new CertificateValidation(keys, transport);
        cms = new CmsOperations(keys, validation, transport);
        this.xmlEnabled = xmlEnabled;
    }

    private XmlSupport loadXML() throws Failure {
        try {
            return new XmlOperations(keys, validation);
        } catch (LinkageError | RuntimeException error) {
            String detail = error instanceof NoClassDefFoundError
                    ? ": " + error.getMessage() : "";
            throw new Failure(Failure.INVALID_ARGUMENT,
                    "Cannot initialize XML libraries. Check Kalkan XMLDSig, xmlsec and SLF4J" + detail);
        }
    }

    void beginOperation() {
        validation.beginOperation();
    }

    byte[][] dispatch(int opcode, byte[][] args) throws Exception {
        return switch (opcode) {
            case Wire.Init.CODE -> initialize(Wire.Init.decode(args));
            case Wire.Hash.CODE -> hash(Wire.Hash.decode(args));
            case Wire.LoadKeyStore.CODE -> loadKeyStore(Wire.LoadKeyStore.decode(args));
            case Wire.SignCMS.CODE -> sign(Wire.SignCMS.decode(args));
            case Wire.VerifyCMS.CODE -> verify(Wire.VerifyCMS.decode(args));
            case Wire.SignHash.CODE -> signHash(Wire.SignHash.decode(args));
            case Wire.GetCertFromCMS.CODE -> cmsCertificate(Wire.GetCertFromCMS.decode(args));
            case Wire.LoadTrustedCertificate.CODE -> loadTrust(Wire.LoadTrustedCertificate.decode(args));
            case Wire.ExportCertificate.CODE -> exportCertificate(Wire.ExportCertificate.decode(args));
            case Wire.ConfigureRevocation.CODE -> configureRevocation(Wire.ConfigureRevocation.decode(args));
            case Wire.ValidateCertificate.CODE -> validateCertificate(Wire.ValidateCertificate.decode(args));
            case Wire.SetTSAURL.CODE -> configureTimestamp(Wire.SetTSAURL.decode(args));
            case Wire.GetTimeFromSig.CODE -> signatureTimestamp(Wire.GetTimeFromSig.decode(args));
            case Wire.SignXML.CODE,
                    Wire.VerifyXML.CODE,
                    Wire.SignWSSE.CODE,
                    Wire.GetCertFromXML.CODE,
                    Wire.GetSigAlgFromXML.CODE -> dispatchXML(opcode, args);
            default -> throw new Failure(Failure.UNSUPPORTED, "Unsupported Java worker operation");
        };
    }

    private byte[][] initialize(Wire.Init input) throws Failure {
        if (xmlEnabled) {
            xml = loadXML();
        }
        transport.setOutputLimit(input.Limit());
        return new byte[][] {utf8(Wire.VERSION)};
    }

    private byte[][] hash(Wire.Hash input) throws Exception {
        String algorithm = hashName(input.Algorithm());
        MessageDigest digest = MessageDigest.getInstance(algorithm, PROVIDER);
        return new byte[][] {digest.digest(input.Data())};
    }

    private byte[][] loadKeyStore(Wire.LoadKeyStore input) throws Exception {
        String path = input.Path();
        byte[] password = input.Password();
        String alias = input.Alias();
        keys.loadKeyStore(path, password, alias);
        return NO_FIELDS;
    }

    private byte[][] sign(Wire.SignCMS input) throws Exception {
        String alias = input.Alias();
        byte[] data = input.Data();
        boolean detached = input.Detached();
        boolean includeCertificate = input.IncludeCertificate();
        boolean skipCertificateTime = input.SkipTime();
        boolean timestamp = input.Timestamp();
        byte[] existingCMS = input.Existing();
        boolean implicitCMS = input.Implicit();
        var options =
                new CmsOperations.SignOptions(
                        detached, includeCertificate, skipCertificateTime, timestamp);
        return new byte[][] {cms.sign(alias, data, options, existingCMS, implicitCMS)};
    }

    private byte[][] signHash(Wire.SignHash input) throws Exception {
        String alias = input.Alias();
        byte[] digest = input.Digest();
        boolean includeCertificate = input.IncludeCertificate();
        boolean skipCertificateTime = input.SkipTime();
        boolean timestamp = input.Timestamp();
        var options =
                new CmsOperations.SignOptions(
                        true, includeCertificate, skipCertificateTime, timestamp);
        return new byte[][] {cms.signHash(alias, digest, options)};
    }

    private byte[][] verify(Wire.VerifyCMS input) throws Exception {
        byte[] cmsData = input.Signature();
        byte[] content = input.Content();
        boolean detached = input.Detached();
        int signerID = input.SignerID();
        boolean skipCertificateTime = input.SkipTime();
        String alias = input.Alias();
        boolean includeContent = input.IncludeContent();
        return cms.verify(
                cmsData, content, detached, signerID,
                skipCertificateTime, alias, includeContent);
    }

    private byte[][] cmsCertificate(Wire.GetCertFromCMS input) throws Exception {
        return cms.certificates(input.Signature(), input.SignerID());
    }

    private byte[][] loadTrust(Wire.LoadTrustedCertificate input) throws Exception {
        validation.loadTrust(input.Certificate(), input.Role());
        return NO_FIELDS;
    }

    private byte[][] exportCertificate(Wire.ExportCertificate input) throws Exception {
        return new byte[][] {keys.key(input.Alias()).certificate.getEncoded()};
    }

    private byte[][] configureRevocation(Wire.ConfigureRevocation input) throws Exception {
        String mode = input.Mode();
        String source = input.Source();
        byte[] localCRLs = input.LocalCRLs();
        validation.configureRevocation(mode, source, localCRLs);
        return NO_FIELDS;
    }

    private byte[][] validateCertificate(Wire.ValidateCertificate input) throws Exception {
        byte[] certificate = input.Certificate();
        String revocationMode = input.Mode();
        String revocationSource = input.Source();
        byte[] localCRLs = input.LocalCRLs();
        Date checkTime = input.CheckTime();
        boolean returnOCSP = input.ReturnOCSP();
        boolean skipTime = input.SkipTime();
        var request =
                new CertificateValidation.Request(
                        certificate,
                        revocationMode,
                        revocationSource,
                        localCRLs,
                        skipTime,
                        checkTime,
                        returnOCSP);
        return validation.validateCertificate(request);
    }

    private byte[][] configureTimestamp(Wire.SetTSAURL input) throws Failure {
        cms.setTimestampURL(input.URL());
        return NO_FIELDS;
    }

    private byte[][] signatureTimestamp(Wire.GetTimeFromSig input) throws Exception {
        Date timestamp = cms.getTimestamp(input.Signature(), input.SignerID());
        return new byte[][] {utf8(Long.toString(timestamp.getTime()))};
    }

    private byte[][] dispatchXML(int opcode, byte[][] args) throws Exception {
        if (xml == null) {
            throw new Failure(Failure.UNSUPPORTED, "XML operations require WithJavaXMLLibraries");
        }
        return xml.dispatch(opcode, args);
    }
}
