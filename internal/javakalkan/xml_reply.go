package javakalkan

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/skarm/kalkan/internal/soap"
)

const dsNamespace = "http://www.w3.org/2000/09/xmldsig#"

// The worker authenticates every signature. Check its wire representation
// independently, including direct children, cardinality and the requested URI.
type replySignature struct {
	Infos []struct {
		Canonical  []replyAlgorithm `xml:"http://www.w3.org/2000/09/xmldsig# CanonicalizationMethod"`
		Method     []replyAlgorithm `xml:"http://www.w3.org/2000/09/xmldsig# SignatureMethod"`
		References []struct {
			Attributes []xml.Attr       `xml:",any,attr"`
			Method     []replyAlgorithm `xml:"http://www.w3.org/2000/09/xmldsig# DigestMethod"`
			Digest     []string         `xml:"http://www.w3.org/2000/09/xmldsig# DigestValue"`
		} `xml:"http://www.w3.org/2000/09/xmldsig# Reference"`
	} `xml:"http://www.w3.org/2000/09/xmldsig# SignedInfo"`
	Values []string `xml:"http://www.w3.org/2000/09/xmldsig# SignatureValue"`
}

type replyAlgorithm struct {
	Attributes []xml.Attr `xml:",any,attr"`
}

// Struct tags with an empty namespace match attributes in any namespace.
// Read only the unqualified XMLDSig attribute and reject duplicate names.
func exactAttribute(attrs []xml.Attr, local string) (string, bool) {
	var value string

	found := false

	for _, attr := range attrs {
		if attr.Name.Local != local || attr.Name.Space == "xmlns" {
			continue
		}

		if found || attr.Name.Space != "" {
			return "", false
		}

		value, found = attr.Value, true
	}

	return value, found
}

func oneAlgorithm(values []replyAlgorithm) bool {
	if len(values) != 1 {
		return false
	}

	value, ok := exactAttribute(values[0].Attributes, "Algorithm")

	return ok && value != ""
}

func oneBinaryValue(values []string) bool {
	if len(values) != 1 {
		return false
	}

	value, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(values[0]), ""))

	return err == nil && len(value) > 0
}

func (s replySignature) check(uri string) (valid, matched bool) {
	if len(s.Infos) != 1 || !oneBinaryValue(s.Values) {
		return false, false
	}

	info := s.Infos[0]
	if !oneAlgorithm(info.Canonical) || !oneAlgorithm(info.Method) || len(info.References) == 0 {
		return false, false
	}

	for _, ref := range info.References {
		got, ok := exactAttribute(ref.Attributes, "URI")
		if !ok || !oneAlgorithm(ref.Method) || !oneBinaryValue(ref.Digest) {
			return false, false
		}

		matched = matched || got == uri
	}

	return true, matched
}

func (c *Operation) decodeSignedXML(req XMLRequest, reply wireSignXMLReply, wsse bool) ([]byte, error) {
	if !signedXML(req, reply, wsse) {
		return nil, c.fail(errors.New("invalid signed XML reply"))
	}

	return reply.XML, nil
}

type xmlParent struct {
	name      xml.Name
	qualified string
}

func matchesParent(stack []xmlParent, req XMLRequest, wsse bool) bool {
	if len(stack) == 0 {
		return false
	}

	parent := stack[len(stack)-1]

	if wsse {
		const security = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
		return len(stack) == 3 && stack[1].name == (xml.Name{Space: stack[0].name.Space, Local: "Header"}) && parent.name == (xml.Name{Space: security, Local: "Security"})
	}

	if req.ParentSignNode == "" {
		return len(stack) == 1 && req.ParentNamespace == ""
	}

	return (req.ParentSignNode == parent.name.Local || req.ParentSignNode == parent.qualified) && (req.ParentNamespace == "" || req.ParentNamespace == parent.name.Space)
}

func signatureValue(s string) string { return strings.Join(strings.Fields(s), "") }

// Compare the old signatures in document order. Only the DOM parser can
// interpret legacy input encodings, so the worker also reports its pre-sign count.
func previousSignatures(input []byte) ([]string, bool) {
	d := xml.NewDecoder(bytes.NewReader(input))

	var values []string

	for {
		t, err := d.Token()
		if err != nil {
			return values, errors.Is(err, io.EOF)
		}

		start, ok := t.(xml.StartElement)
		if !ok || start.Name != (xml.Name{Space: dsNamespace, Local: "Signature"}) {
			continue
		}

		var sig replySignature
		if len(values) >= wireMaxCertificates || d.DecodeElement(&sig, &start) != nil || len(sig.Values) != 1 {
			return nil, false
		}

		values = append(values, signatureValue(sig.Values[0]))
	}
}

// Feed the signature subtree to the struct decoder without silently skipping
// a second Signature in an unmodelled child such as KeyInfo.
type signatureTokens struct {
	first  *xml.StartElement
	source *xml.Decoder
	target string
}

func (r *signatureTokens) Token() (xml.Token, error) {
	if r.first != nil {
		start := *r.first
		r.first = nil

		return start, nil
	}

	token, err := r.source.Token()
	if start, ok := token.(xml.StartElement); ok {
		if !uniqueAttributes(start.Attr) || start.Name == (xml.Name{Space: dsNamespace, Local: "Signature"}) || targetCount(start.Attr, r.target) != 0 {
			return nil, errors.New("invalid XML signature subtree")
		}
	}

	return token, err
}

type xmlAppend struct {
	req                XMLRequest
	wsse               bool
	previous, inserted int
	old                []string
	readable           bool
	uri                string
}

func (a xmlAppend) checkSignature(d *xml.Decoder, start xml.StartElement, stack []xmlParent, index int) bool {
	var s replySignature
	if index > a.previous || targetCount(start.Attr, a.req.SignNodeID) != 0 || xml.NewTokenDecoder(&signatureTokens{&start, d, a.req.SignNodeID}).Decode(&s) != nil {
		return false
	}

	valid, match := s.check(a.uri)
	if !valid {
		return false
	}

	if index == a.inserted {
		return match && len(s.Infos[0].References) == 1 && matchesParent(stack, a.req, a.wsse)
	}

	if index > a.inserted {
		index--
	}

	return !a.readable || a.old[index] == signatureValue(s.Values[0])
}

func signedXML(req XMLRequest, reply wireSignXMLReply, wsse bool) bool {
	previous, err := strconv.Atoi(reply.Previous)
	if err != nil || previous < 0 || previous >= wireMaxCertificates || wsse && previous != 0 {
		return false
	}

	inserted, err := strconv.Atoi(reply.Inserted)
	if err != nil || inserted < 0 || inserted > previous || bytes.Equal(req.XML, reply.XML) {
		return false
	}

	old, readable := previousSignatures(req.XML)
	if readable && len(old) != previous {
		return false
	}

	uri := ""
	if req.SignNodeID != "" {
		uri = "#" + req.SignNodeID
	}

	appendResult := xmlAppend{req: req, wsse: wsse, previous: previous, inserted: inserted, old: old, readable: readable, uri: uri}

	return appendResult.checkDocument(reply.XML)
}

// encoding/xml accepts repeated attributes, including aliases for one namespace.
func uniqueAttributes(attrs []xml.Attr) bool {
	if len(attrs) < 2 {
		return true
	}

	seen := make(map[xml.Name]struct{}, len(attrs))
	for _, attr := range attrs {
		if _, ok := seen[attr.Name]; ok {
			return false
		}

		seen[attr.Name] = struct{}{}
	}

	return true
}

// Match the Java DOM ID registry, including numeric unqualified IDs.
func targetCount(attrs []xml.Attr, id string) int {
	if id == "" {
		return 0
	}

	count := 0

	for _, attr := range attrs {
		if attr.Value != id {
			continue
		}

		n := attr.Name
		if n.Space == "" && (n.Local == "Id" || n.Local == "ID" || n.Local == "id") ||
			n.Space == soap.WSUNamespace && n.Local == "Id" ||
			n.Space == "http://www.w3.org/XML/1998/namespace" && n.Local == "id" {
			count++
		}
	}

	return count
}

func (a xmlAppend) checkDocument(data []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(data))

	var stack []xmlParent

	roots, count, targets := 0, 0, 0

	for {
		offset := d.InputOffset()

		t, err := d.Token()
		if err != nil {
			return errors.Is(err, io.EOF) && roots == 1 && len(stack) == 0 && count == a.previous+1 && (a.req.SignNodeID == "" || targets == 1)
		}

		switch v := t.(type) {
		case xml.StartElement:
			if !uniqueAttributes(v.Attr) {
				return false
			}

			if len(stack) == 0 {
				roots++

				if soap.IsEnvelope(v.Name) != a.wsse {
					return false
				}
			}

			if v.Name == (xml.Name{Space: dsNamespace, Local: "Signature"}) {
				if !a.checkSignature(d, v, stack, count) {
					return false
				}

				count++

				continue
			}

			targets += targetCount(v.Attr, a.req.SignNodeID)

			// encoding/xml resolves prefixes. Preserve the lexical QName too,
			// since the public parent selector accepts either spelling.
			tag := data[offset+1 : d.InputOffset()]

			end := bytes.IndexAny(tag, " \t\r\n/>")
			if end < 0 {
				return false
			}

			stack = append(stack, xmlParent{v.Name, string(tag[:end])})
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return false
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(v)) != 0 {
				return false
			}
		}
	}
}
