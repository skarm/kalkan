package kalkan

import (
	"bytes"
	"strings"
	"testing"
)

func BenchmarkXMLCertificateInput(b *testing.B) {
	for _, tc := range []struct {
		name             string
		rows, signatures int
		withID           bool
	}{
		{"small", 1, 1, false},
		{"smallID", 1, 1, true},
		{"large", 8192, 1, false},
		{"largeID", 8192, 1, true},
		{"multiple", 1024, 8, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			id := ""
			if tc.withID {
				id = `Id="2"`
			}
			document := []byte(`<root xmlns:ds="` + xmlnsDSig + `">` +
				strings.Repeat(strings.Repeat("<item>12345</item>", tc.rows)+
					"<ds:Signature "+id+"><ds:SignatureValue>YWJj</ds:SignatureValue></ds:Signature>", tc.signatures) + "</root>")
			want := bytes.ReplaceAll(document, []byte(`Id="2"`), nil)
			if !bytes.Equal(xmlCertificateInput(document), want) {
				b.Fatal("unexpected extraction input")
			}
			b.SetBytes(int64(len(document)))
			b.ReportAllocs()
			for b.Loop() {
				xmlCertificateInput(document)
			}
		})
	}
}

func BenchmarkXMLCertificateLegacy(b *testing.B) {
	document := []byte(`<?xml version="1.0" encoding="windows-1251"?><root>` +
		strings.Repeat("<item>\xcf\xf0\xe8\xe2\xe5\xf2</item>", 8192) +
		`<Signature xmlns="` + xmlnsDSig + `"/></root>`)
	b.ReportAllocs()
	b.SetBytes(int64(len(document)))
	for b.Loop() {
		xmlCertificateInput(document)
	}
}
