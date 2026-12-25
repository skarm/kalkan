// Package soap describes the envelope shared by the root and isolated clients.
package soap

import (
	"encoding/xml"
	"math"
)

const (
	EnvelopeNamespace12 = "http://www.w3.org/2003/05/soap-envelope"
	EnvelopeNamespace   = "http://schemas.xmlsoap.org/soap/envelope/"
	WSUNamespace        = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"

	Prefix = `<soap:Envelope xmlns:soap="` + EnvelopeNamespace +
		`" xmlns:wsu="` + WSUNamespace + `"><soap:Body wsu:Id="`
	AfterID = `">`
	Suffix  = `</soap:Body></soap:Envelope>`
)

// IsEnvelope recognizes both SOAP profiles supported by the client.
func IsEnvelope(name xml.Name) bool {
	return name.Local == "Envelope" && (name.Space == EnvelopeNamespace || name.Space == EnvelopeNamespace12)
}

// Size returns the wrapped byte length and the effective input limit.
// The native length is a C int. The trailing NUL needs one additional
// addressable byte but is excluded from the logical input size.
func Size(payload []byte, id string, maxSize int64) (size, limit int64) {
	const overhead = len(Prefix) + len(AfterID) + len(Suffix)

	limit = min(math.MaxInt32, math.MaxInt-1)
	if maxSize > 0 {
		limit = min(limit, maxSize)
	}

	return int64(overhead) + int64(len(id)) + int64(len(payload)), limit
}
