package cmsinput

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"
)

// Use a minimal signer envelope. The SDK owns signature authentication.
func testEnvelope(t *testing.T, data []byte) []byte {
	t.Helper()
	return testMembers(t, data, []int{1}, nil, nil)
}

func testMembers(t *testing.T, data []byte, signers, certs, crls []int) []byte {
	t.Helper()
	type member struct{ Version int }
	members := func(values []int) []member {
		items := make([]member, 0, len(values))
		for _, v := range values {
			items = append(items, member{v})
		}
		return items
	}
	type contentInfo struct {
		Type asn1.ObjectIdentifier
		Data []byte `asn1:"optional,explicit,tag:0"`
	}
	type signedData struct {
		Version      int
		Algorithms   []asn1.ObjectIdentifier `asn1:"set"`
		Content      contentInfo
		Certificates []member `asn1:"optional,tag:0"`
		Revocation   []member `asn1:"optional,tag:1"`
		Signers      []member `asn1:"set"`
	}
	v := struct {
		Type   asn1.ObjectIdentifier
		Signed signedData `asn1:"explicit,tag:0"`
	}{
		Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Signed: signedData{
			Version:      1,
			Content:      contentInfo{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, Data: data},
			Certificates: members(certs), Revocation: members(crls), Signers: members(signers),
		},
	}
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestEmptyAttachedContentIsPresent(t *testing.T) {
	for _, payload := range [][]byte{nil, {}, []byte("payload")} {
		der := testEnvelope(t, payload)
		detached := payload == nil
		if err := Check(der, payload, detached); err != nil {
			t.Fatalf("payload %#v: %v", payload, err)
		}
		if err := Check(der, payload, !detached); err == nil {
			t.Fatalf("wrong mode accepted for %#v", payload)
		}
		if !detached && Check(der, []byte("other"), false) == nil {
			t.Fatal("mismatch accepted")
		}
		for i := range der {
			if _, err := parse(der[:i], signingDER); err == nil {
				t.Fatalf("accepted prefix %d", i)
			}
		}
	}
}

func TestSigningResultInvariants(t *testing.T) {
	for _, payload := range [][]byte{nil, {}, []byte("original")} {
		detached := payload == nil
		one := testEnvelope(t, payload)
		var initial Document
		if err := initial.CheckResult(one, payload, detached); err != nil {
			t.Fatal(err)
		}
		original := testMembers(t, payload, []int{2, 2, 3}, []int{4, 5}, []int{6, 7})
		if initial.CheckResult(original, payload, detached) == nil {
			t.Fatal("multiple initial signers")
		}
		before, err := BeforeSigning(original, payload, detached)
		if err != nil {
			t.Fatal(err)
		}
		added, certs, crls := []int{1, 2, 2, 3}, []int{5, 4, 8}, []int{7, 6}
		valid := testMembers(t, payload, added, certs, crls)
		if err := before.CheckResult(valid, payload, detached); err != nil {
			t.Fatal(err)
		}
		if before.CheckResult(valid, payload, !detached) == nil {
			t.Fatal("changed mode")
		}
		if !detached && before.CheckResult(valid, []byte("other"), false) == nil {
			t.Fatal("changed payload")
		}
		for name, bad := range map[string][]byte{
			"unchanged":        original,
			"lost duplicate":   testMembers(t, payload, []int{1, 2, 3, 3}, certs, crls),
			"extra signer":     testMembers(t, payload, []int{1, 2, 2, 3, 4}, certs, crls),
			"lost certificate": testMembers(t, payload, added, []int{5, 8}, crls),
			"lost CRL":         testMembers(t, payload, added, certs, []int{6, 8}),
		} {
			if before.CheckResult(bad, payload, detached) == nil {
				t.Errorf("%s accepted", name)
			}
		}
	}
}

// Use indefinite lengths at each wrapper, including nested OCTET STRINGs.
func TestVerifiedStreamingBER(t *testing.T) {
	wrap := func(tag byte, data []byte) []byte {
		return append(append([]byte{tag, 0x80}, data...), 0, 0)
	}
	envelope := func(chunks []byte) []byte {
		const oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07"
		content := wrap(0x30, append([]byte(oid+"\x01"), wrap(0xa0, chunks)...))
		signed := append([]byte{2, 1, 1, 0x31, 0}, content...)
		signed = append(signed, 0x31, 5, 0x30, 3, 2, 1, 1)
		return wrap(0x30, append([]byte(oid+"\x02"), wrap(0xa0, wrap(0x30, signed))...))
	}
	chunks := append([]byte{4, 3, 'a', 0, 0}, wrap(0x24, []byte{4, 1, 'b'})...)
	encoded := envelope(wrap(0x24, chunks))
	got, err := VerifiedContent(encoded)
	if err != nil || string(got) != "a\x00\x00b" {
		t.Fatalf("assembled content = %q, %v", got, err)
	}
	if _, err := BeforeSigning(encoded, got, false); err == nil {
		t.Fatal("append requires DER")
	}
	if empty, err := VerifiedContent(envelope(wrap(0x24, nil))); err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("empty attached content lost")
	}
	for i := range encoded {
		if _, err := VerifiedContent(encoded[:i]); err == nil {
			t.Fatalf("accepted prefix %d", i)
		}
	}
	deep := []byte{4, 0}
	for range 20 {
		deep = wrap(0x24, deep)
	}
	for _, bad := range [][]byte{
		append(encoded, 0), envelope(wrap(0x24, []byte{2, 1, 1})), envelope(deep),
		envelope(wrap(4, nil)), envelope([]byte{0x24, 0x80, 0, 1}),
	} {
		if _, err := VerifiedContent(bad); err == nil {
			t.Fatal("accepted malformed or excessively nested content")
		}
	}
}

func TestImplicitAppendClassification(t *testing.T) {
	for _, ordinary := range [][]byte{nil, []byte("ordinary"), {48, 3, 2, 1, 1}} {
		if _, data, err := ImplicitAppend(ordinary); err != nil || data != nil {
			t.Fatalf("ordinary input: %x %v", data, err)
		}
	}
	for _, payload := range [][]byte{{}, []byte("payload")} {
		der := testEnvelope(t, payload)
		doc, data, err := ImplicitAppend(der)
		if err != nil || data == nil || !bytes.Equal(data, payload) || doc.count != 1 {
			t.Fatalf("attached: %x %v", data, err)
		}
		for _, badOID := range []string{"\x80" + oidData[1:], oidData[:8] + "\x81"} {
			bad := bytes.Replace(der, []byte(oidData), []byte(badOID), 1)
			if _, _, err := ImplicitAppend(bad); err == nil || errors.Is(err, ErrUnsupportedAppend) {
				t.Fatalf("bad OID: %v", err)
			}
			if CheckAttached(bad) == nil {
				t.Fatal("malformed OID accepted")
			}
		}
		overflow := append([]byte{0x30, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0}, der[2:]...)
		if _, _, err := ImplicitAppend(overflow); err == nil || errors.Is(err, ErrUnsupportedAppend) {
			t.Fatalf("overflowing length: %v", err)
		}
		for end := 13; end < len(der); end++ {
			if _, _, err := ImplicitAppend(der[:end]); err == nil || errors.Is(err, ErrUnsupportedAppend) {
				t.Fatalf("truncated at %d: %v", end, err)
			}
		}
	}
	if _, _, err := ImplicitAppend(testEnvelope(t, nil)); err == nil {
		t.Fatal("detached CMS selected implicit append")
	}
}

func TestBERLengthsAtEveryLevel(t *testing.T) {
	// Padded lengths for OIDs, version, fields and primitive segments inside
	// indefinite wrappers exercise both the scanner and the field decoder.
	wrap := func(tag byte, data ...[]byte) []byte {
		body := bytes.Join(data, nil)
		return append([]byte{tag, 0x82, 0, byte(len(body))}, body...)
	}
	for _, octets := range [][]byte{wrap(4, []byte("a\x00\x00b")), wrap(0x24, wrap(4, []byte("a\x00\x00")), wrap(4, []byte("b")))} {
		content := wrap(48, wrap(6, []byte(oidData)), wrap(0xa0, octets))
		signed := wrap(48, wrap(2, []byte{1}), wrap(49), content, wrap(49, wrap(48, wrap(2, []byte{1}))))
		body := bytes.Join([][]byte{wrap(6, []byte(oidSignedData)), wrap(0xa0, signed)}, nil)
		for _, encoded := range [][]byte{wrap(48, body), append(append([]byte{48, 128}, body...), 0, 0)} {
			got, err := VerifiedContent(encoded)
			if err != nil || string(got) != "a\x00\x00b" || CheckAttached(encoded) != nil {
				t.Fatalf("content=%x err=%v", got, err)
			}
			if _, _, err := ImplicitAppend(encoded); !errors.Is(err, ErrUnsupportedAppend) {
				t.Fatalf("implicit append: %v", err)
			}
			if _, err := BeforeSigning(encoded, got, false); !errors.Is(err, ErrUnsupportedAppend) {
				t.Fatalf("explicit append: %v", err)
			}
		}
	}
	for _, invalid := range [][]byte{{4, 128, 0, 0}, {48, 255}, {48, 130, 0}, {48, 129, 1}, {48, 136, 128, 0, 0, 0, 0, 0, 0, 0}, {48, 128, 4, 130, 255, 255, 0, 0}} {
		if _, _, ok := berValue(invalid); ok {
			t.Errorf("accepted %x", invalid)
		}
	}
}
