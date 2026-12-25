// Package cmsinput checks CMS framing and content binding. Authentication of
// the signed attributes and signer certificates belongs to the provider.
package cmsinput

import (
	"bytes"
	"encoding/asn1"
	"errors"
)

type fields struct {
	raw []byte
	ber bool
}

func (f *fields) take(tag byte) (fields, bool) {
	if len(f.raw) < 2 || f.raw[0] != tag {
		return fields{}, false
	}

	if f.ber && f.raw[1] == 0x80 && tag&0x20 != 0 {
		body, rest, ok := indefiniteBody(f.raw[2:])
		if !ok {
			return fields{}, false
		}

		f.raw = rest

		return fields{raw: body, ber: true}, true
	}

	var v asn1.RawValue

	rest, err := asn1.Unmarshal(f.raw, &v)
	if err != nil {
		return fields{}, false
	}

	f.raw = rest

	return fields{raw: v.Bytes, ber: f.ber}, true
}

func (f *fields) only(tag byte) (fields, bool) {
	v, ok := f.take(tag)
	return v, ok && len(f.raw) == 0
}

func (f *fields) contentType(oid asn1.ObjectIdentifier) bool {
	var got asn1.ObjectIdentifier

	rest, err := asn1.Unmarshal(f.raw, &got)
	if err != nil || oid != nil && !got.Equal(oid) {
		return false
	}

	f.raw = rest

	return true
}

// Check requires a single SignedData containing id-data. Presence of [0],
// including an empty OCTET STRING, distinguishes attached from detached CMS.
func Check(der, payload []byte, detached bool) error {
	doc, err := parse(der, signingDER)
	if err != nil {
		return err
	}

	return doc.checkPayload(payload, detached)
}

func (doc Document) checkPayload(payload []byte, detached bool) error {
	if detached != (doc.data == nil) {
		return errors.New("CMS detached mode mismatch")
	}

	if !detached && !bytes.Equal(doc.data, payload) {
		return errors.New("CMS payload mismatch")
	}

	return nil
}

// Content returns a view into der, or nil for a detached signature.
func Content(der []byte) ([]byte, error) {
	doc, err := parse(der, signingDER)
	return doc.data, err
}

// VerifiedContent reads eContent after provider verification. Unlike append,
// verification also supports signed content whose OID is not id-data.
func VerifiedContent(encoded []byte) ([]byte, error) {
	doc, err := parse(encoded, verifiedCMS)
	return doc.data, err
}

// Document is a read-only view over the original SignedData. The zero value
// describes the absence of a container before the first signing operation.
type Document struct {
	data                        []byte
	signers, certificates, crls []byte
	count                       int
}

// BeforeSigning validates existing inputs before any worker request.
func BeforeSigning(existing, payload []byte, detached bool) (Document, error) {
	if len(existing) == 0 {
		return Document{}, nil
	}

	doc, err := parse(existing, signingDER)
	if err != nil {
		return Document{}, err
	}

	return doc, doc.checkPayload(payload, detached)
}

// CheckResult compares SET members by full DER, independently of DER sort order.
// Repeated signer records are significant. The provider may deduplicate certificates.
func (before Document) CheckResult(der, payload []byte, detached bool) error {
	after, err := parse(der, signingDER)
	if err != nil {
		return err
	}

	if err = after.checkPayload(payload, detached); err != nil {
		return err
	}

	if after.count != before.count+1 || !containsMembers(after.signers, before.signers, true) {
		return errors.New("expected exactly one additional CMS signer")
	}

	if !containsMembers(after.certificates, before.certificates, false) {
		return errors.New("lost CMS certificate")
	}

	if !containsMembers(after.crls, before.crls, true) {
		return errors.New("lost CMS revocation information")
	}

	return nil
}

func containsMembers(after, before []byte, multiplicity bool) bool {
	if len(before) == 0 || bytes.Equal(before, after) {
		return true
	}

	needed := make(map[string]int)

	for len(before) > 0 {
		var item asn1.RawValue

		rest, err := asn1.Unmarshal(before, &item)
		if err != nil {
			return false
		}

		needed[string(item.FullBytes)]++
		before = rest
	}

	for len(after) > 0 {
		var item asn1.RawValue

		rest, err := asn1.Unmarshal(after, &item)
		if err != nil {
			return false
		}

		key := string(item.FullBytes)
		if multiplicity && needed[key] > 1 {
			needed[key]--
		} else {
			delete(needed, key)
		}

		after = rest
	}

	return len(needed) == 0
}

type parseMode uint8

const (
	signingDER parseMode = iota
	verifiedCMS
)

func parse(encoded []byte, mode parseMode) (Document, error) {
	var doc Document

	input := fields{raw: encoded, ber: mode == verifiedCMS}

	info, ok := input.only(0x30)
	if !ok || !info.contentType(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		return Document{}, errors.New("expected CMS SignedData")
	}

	wrapper, ok := info.only(0xa0)
	if !ok {
		return Document{}, errors.New("invalid CMS ContentInfo")
	}

	signed, ok := wrapper.only(0x30)
	if !ok {
		return Document{}, errors.New("invalid CMS SignedData")
	}

	var version int

	rest, err := asn1.Unmarshal(signed.raw, &version)
	if err != nil {
		return Document{}, errors.New("invalid CMS version")
	}

	signed.raw = rest
	if _, ok = signed.take(0x31); !ok {
		return Document{}, errors.New("invalid CMS digest algorithms")
	}

	var requiredType asn1.ObjectIdentifier
	if mode == signingDER {
		requiredType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	}

	content, ok := signed.take(0x30)
	if !ok || !content.contentType(requiredType) {
		return Document{}, errors.New("expected CMS data content")
	}

	certificates, _ := signed.take(0xa0)
	crls, _ := signed.take(0xa1)
	doc.certificates, doc.crls = certificates.raw, crls.raw

	signers, ok := signed.only(0x31)
	if !ok || len(signers.raw) == 0 {
		return Document{}, errors.New("invalid CMS signer set")
	}

	doc.signers = signers.raw
	for len(signers.raw) > 0 {
		doc.count++

		if signer, ok := signers.take(0x30); !ok || len(signer.raw) == 0 {
			return Document{}, errors.New("invalid CMS signer")
		}
	}

	if len(content.raw) == 0 {
		return doc, nil
	}

	explicit, ok := content.only(0xa0)
	if !ok {
		return Document{}, errors.New("invalid CMS encapsulated content")
	}

	if explicit.ber && len(explicit.raw) > 0 && explicit.raw[0] == 0x24 {
		chunks, ok := explicit.only(0x24)
		if !ok {
			return Document{}, errors.New("invalid constructed CMS octet string")
		}

		doc.data, err = chunks.appendOctets([]byte{}, 0)

		return doc, err
	}

	data, ok := explicit.only(0x04)
	if !ok {
		return Document{}, errors.New("expected CMS octet string")
	}

	doc.data = data.raw

	return doc, nil
}
