package kalkan

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/skarm/kalkan/internal/certinfo"
)

func (b *javaBackend) CertificateInfo(ctx context.Context, query certificateQuery) (*CertificateInfo, error) {
	cert, err := x509.ParseCertificate(query.der)
	if err != nil {
		return nil, fmt.Errorf("%w: certificate properties: %w", ErrInvalidInput, err)
	}

	op := b.client.WithContext(ctx)

	var info CertificateInfo

	for remaining := query.fields; remaining != 0; remaining &= remaining - 1 {
		field := remaining & -remaining

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		size, err := readJavaProperty(&info, cert, field)
		if err != nil {
			return nil, errors.Join(ErrInvalidInput, err)
		}

		if err := op.CheckOutputSize("X509CertificateGetInfo", size); err != nil {
			return nil, err
		}
	}

	info.applySubjectDetails(cert.Subject)

	return &info, nil
}

func readJavaProperty(info *CertificateInfo, cert *x509.Certificate, field CertificateInfoField) (int, error) {
	var size int

	switch field {
	case CertificateInfoSubject:
		info.Subject = cert.Subject.String()
		return len(info.Subject), nil
	case CertificateInfoIssuer:
		info.Issuer = cert.Issuer.String()
		return len(info.Issuer), nil
	case CertificateInfoSerialNumber:
		info.SerialNumber = certinfo.Label("certificateSerialNumber", strings.ToUpper(cert.SerialNumber.Text(16)))
		return len(info.SerialNumber), nil
	case CertificateInfoValidFrom:
		info.ValidFrom = cert.NotBefore.UTC()
		return len("notBefore=") + len(info.ValidFrom.Format(time.RFC3339)), nil
	case CertificateInfoValidUntil:
		info.ValidUntil = cert.NotAfter.UTC()
		return len("notAfter=") + len(info.ValidUntil.Format(time.RFC3339)), nil
	case CertificateInfoSubjectCountry:
		info.SubjectCountry, size = certinfo.Attribute(cert, "2.5.4.6", "C")
		return size, nil
	case CertificateInfoSubjectOrganization:
		info.SubjectOrganization, size = certinfo.Attribute(cert, "2.5.4.10", "O")
		return size, nil
	case CertificateInfoSubjectSerialNumber:
		info.SubjectSerialNumber, size = certinfo.Attribute(cert, "2.5.4.5", "serialNumber")

		return size, nil
	case CertificateInfoSubjectOrganizationalUnit:
		info.SubjectOrganizationalUnit, size = certinfo.Attribute(cert, "2.5.4.11", "OU")

		return size, nil
	case CertificateInfoPolicy:
		for _, id := range cert.Policies {
			info.Policies = append(info.Policies, id.String())
		}

		info.Policy = certinfo.Label("certificatePolicies", strings.Join(info.Policies, ", "))

		return len(info.Policy), nil
	case CertificateInfoKeyUsage:
		info.KeyUsages = certinfo.KeyUsages(cert)
		info.KeyUsage = certinfo.Label("keyUsage", strings.Join(info.KeyUsages, ", "))

		return len(info.KeyUsage), nil
	case CertificateInfoExtKeyUsage:
		usages, err := certinfo.ExtendedKeyUsages(cert)
		if usages != nil {
			info.ExtKeyUsages = usages
			info.ExtKeyUsage = certinfo.Label("extendedKeyUsage", strings.Join(usages, ", "))
		}

		return len(info.ExtKeyUsage), err
	case CertificateInfoAuthKeyID:
		info.AuthKeyID = certinfo.Label("authorityKeyIdentifier", strings.ToUpper(hex.EncodeToString(cert.AuthorityKeyId)))
		return len(info.AuthKeyID), nil
	case CertificateInfoSubjKeyID:
		info.SubjKeyID = certinfo.Label("subjectKeyIdentifier", strings.ToUpper(hex.EncodeToString(cert.SubjectKeyId)))
		return len(info.SubjKeyID), nil
	case CertificateInfoSignatureAlgorithm:
		name, err := certinfo.SignatureAlgorithm(cert)
		info.SignatureAlgorithm, info.AlgorithmSignCert = name, name

		return len(name), err
	case CertificateInfoPublicKey:
		info.PublicKey = base64.StdEncoding.EncodeToString(cert.RawSubjectPublicKeyInfo)
		return len(info.PublicKey), nil
	case CertificateInfoOCSPURL:
		info.OCSPURL = certinfo.Label("OCSP", strings.Join(cert.OCSPServer, ", "))
		return len(info.OCSPURL), nil
	case CertificateInfoCRLURL:
		info.CRLURL = certinfo.Label("crlDistributionPoints", strings.Join(cert.CRLDistributionPoints, ", "))
		return len(info.CRLURL), nil
	case CertificateInfoDeltaCRLURL:
		value, err := certinfo.DeltaCRL(cert)
		info.DeltaCRLURL = value

		return len(value), err
	default:
		return 0, fmt.Errorf("unknown certificate field %d", field)
	}
}

func (b *javaBackend) ExportCertificate(ctx context.Context) (*x509.Certificate, error) {
	return b.client.WithContext(ctx).ExportCertificate()
}

func (b *javaBackend) CMSCertificates(ctx context.Context, s Source) ([]*x509.Certificate, error) {
	return b.client.WithContext(ctx).CMSCertificates(javaInput(s))
}

func (b *javaBackend) XMLCertificates(ctx context.Context, doc []byte) ([]*x509.Certificate, error) {
	return b.client.WithContext(ctx).XMLCertificates(doc)
}
