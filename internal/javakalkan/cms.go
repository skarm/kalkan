package javakalkan

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/skarm/kalkan/internal/cmsinput"
)

type SignOptions struct {
	Alias                                   string
	IncludeCertificate, SkipTime, Timestamp bool
	Output                                  Encoding
}

type SignRequest struct {
	SignOptions
	Data     Input
	Existing []byte
	Detached bool
}

type VerifyRequest struct {
	Alias              string
	Signature, Data    Input
	SignerID           int
	Detached, SkipTime bool
}

type Verification struct {
	SignerCert, Data []byte
	Info             string
}

func (c *Operation) SignCMS(req SignRequest) ([]byte, error) {
	// PEM selects CMS recognition, but does not decode an ordinary signing payload.
	data, err := c.inputBytes(req.Data, false)
	if err != nil {
		return nil, err
	}

	payload := data
	existing := req.Existing
	implicit := false

	if len(existing) == 0 && !req.Detached && req.Data.Encoding != Raw {
		candidate := data
		if req.Data.Encoding == PEM {
			candidate, _ = decodeSinglePEM(data)
		}

		if isCMSSignedData(candidate) {
			payload, err = cmsinput.Content(candidate)
			if err != nil || payload == nil {
				return nil, fmt.Errorf("%w: implicit append requires attached CMS data", ErrInvalidInput)
			}

			data, existing, implicit = nil, candidate, true
		}
	}

	before, err := cmsinput.BeforeSigning(existing, payload, req.Detached)
	if err != nil {
		return nil, fmt.Errorf("%w: existing CMS: %w", ErrInvalidInput, err)
	}

	fields, err := wireSignCMS{
		Alias:              req.Alias,
		Data:               data,
		Detached:           req.Detached,
		IncludeCertificate: req.IncludeCertificate,
		SkipTime:           req.SkipTime,
		Timestamp:          req.Timestamp,
		Existing:           existing,
		Implicit:           implicit,
	}.call(c)
	if err != nil {
		return nil, err
	}

	if err := before.CheckResult(fields.Signature, payload, req.Detached); err != nil {
		return nil, c.fail(err)
	}

	return c.outputBytes("SignCMS", fields.Signature, req.SignOptions)
}

// Identify only the ContentInfo type here. The worker parses the complete CMS,
// authenticates its existing signers and extracts its attached content.
func isCMSSignedData(encoded []byte) bool {
	var envelope asn1.RawValue
	if _, err := asn1.Unmarshal(encoded, &envelope); err != nil || envelope.Class != asn1.ClassUniversal || envelope.Tag != asn1.TagSequence || !envelope.IsCompound {
		return false
	}

	var contentType asn1.ObjectIdentifier

	_, err := asn1.Unmarshal(envelope.Bytes, &contentType)

	return err == nil && contentType.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
}

func (c *Operation) SignHash(req SignOptions, hash []byte) ([]byte, error) {
	fields, err := wireSignHash{
		Alias:              req.Alias,
		Digest:             hash,
		IncludeCertificate: req.IncludeCertificate,
		SkipTime:           req.SkipTime,
		Timestamp:          req.Timestamp,
	}.call(c)
	if err != nil {
		return nil, err
	}

	if err := (cmsinput.Document{}).CheckResult(fields.Signature, nil, true); err != nil {
		return nil, c.fail(err)
	}

	return c.outputBytes("SignHash", fields.Signature, req)
}

func (c *Operation) VerifyCMS(req VerifyRequest) (Verification, error) {
	var result Verification

	signature, err := c.inputBytes(req.Signature, true)
	if err != nil {
		return result, err
	}

	data, err := c.inputBytes(req.Data, false)
	if err != nil {
		return result, err
	}

	// Only in-memory attached CMS returns the extracted payload.
	includeContent := !req.Detached && req.Signature.Path == ""

	request := wireVerifyCMS{
		Signature:      signature,
		Content:        data,
		Detached:       req.Detached,
		SignerID:       req.SignerID,
		SkipTime:       req.SkipTime,
		Alias:          req.Alias,
		IncludeContent: includeContent,
	}

	fields, err := request.call(c)
	if err != nil {
		return result, err
	}

	return c.decodeVerification(request, fields)
}

func (c *Operation) decodeVerification(req wireVerifyCMS, fields wireVerifyCMSReply) (Verification, error) {
	var result Verification
	if (req.SignerID != 0) != (len(fields.SignerCert) != 0) || !req.IncludeContent && len(fields.Data) != 0 {
		return result, c.fail(errors.New("unexpected CMS verification fields"))
	}

	if len(fields.SignerCert) > 0 {
		if err := c.checkCertificates(fields.SignerCert); err != nil {
			return result, err
		}
	}

	if req.IncludeContent {
		expected, err := cmsinput.VerifiedContent(req.Signature)
		if err != nil {
			return result, unsupported("cannot read CMS content for payload comparison")
		}

		if expected == nil || !bytes.Equal(expected, fields.Data) {
			return result, c.fail(errors.New("CMS verification payload mismatch"))
		}

		result.Data = fields.Data
	}

	result.SignerCert, result.Info = fields.SignerCert, fields.Info

	return result, nil
}

func (c *Operation) CMSCertificates(source Input) ([][]byte, error) {
	return c.cmsCertificates(source, wireAllSigners)
}

func (c *Operation) cmsCertificates(source Input, signID int) ([][]byte, error) {
	der, err := c.inputBytes(source, true)
	if err != nil {
		return nil, err
	}

	fields, err := wireGetCertFromCMS{
		Signature: der,
		SignerID:  signID,
	}.call(c)
	if err != nil {
		return nil, err
	}

	if signID != wireAllSigners && len(fields.Certificates) != 1 {
		return nil, c.fail(errors.New("unexpected CMS certificate count"))
	}

	if err := c.checkCertificates(fields.Certificates...); err != nil {
		return nil, err
	}

	return fields.Certificates, nil
}

func (c *Operation) GetTimeFromSig(source Input) (time.Time, error) {
	der, err := c.inputBytes(source, true)
	if err != nil {
		return time.Time{}, err
	}

	fields, err := wireGetTimeFromSig{
		Signature: der,
		SignerID:  wireFirstTimestampSigner,
	}.call(c)
	if err != nil {
		return time.Time{}, err
	}

	millis, err := strconv.ParseInt(fields.Millis, 10, 64)
	if err != nil {
		return time.Time{}, c.fail(fmt.Errorf("invalid timestamp response: %w", err))
	}

	return time.UnixMilli(millis).UTC(), nil
}

func (c *Operation) outputBytes(operation string, data []byte, options SignOptions) ([]byte, error) {
	switch options.Output {
	case Base64:
		if err := c.CheckOutputSize(operation, base64.StdEncoding.EncodedLen(len(data))); err != nil {
			return nil, err
		}

		data = base64.StdEncoding.AppendEncode(nil, data)
	case PEM:
		encoded := base64.StdEncoding.EncodedLen(len(data))

		size := len("-----BEGIN CMS-----\n-----END CMS-----\n") + encoded + (encoded+63)/64
		if err := c.CheckOutputSize(operation, size); err != nil {
			return nil, err
		}

		data = pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: data})
	}

	if err := c.CheckOutputSize(operation, len(data)); err != nil {
		return nil, err
	}

	return data, nil
}
