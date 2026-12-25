package cmsinput

import (
	"encoding/asn1"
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
			if _, err := Content(der[:i]); err == nil {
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
