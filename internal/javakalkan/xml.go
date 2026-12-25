package javakalkan

import "crypto/x509"

type XMLRequest struct {
	Alias, SignNodeID, ParentSignNode, ParentNamespace string
	XML                                                []byte
	Canonicalization                                   Canonicalization
	SkipTime                                           bool
}

func (c *Operation) SignXML(req XMLRequest) ([]byte, error) {
	result, err := wireSignXML{
		Alias:            req.Alias,
		XML:              req.XML,
		NodeID:           req.SignNodeID,
		Parent:           req.ParentSignNode,
		Namespace:        req.ParentNamespace,
		Canonicalization: req.Canonicalization,
		SkipTime:         req.SkipTime,
	}.call(c)
	if err != nil {
		return nil, err
	}

	return c.decodeSignedXML(req, result, false)
}

func (c *Operation) VerifyXML(req XMLRequest) (string, error) {
	result, err := wireVerifyXML{
		Alias:            req.Alias,
		XML:              req.XML,
		Canonicalization: req.Canonicalization,
		SkipTime:         req.SkipTime,
	}.call(c)

	return result.Info, err
}

func (c *Operation) SignWSSE(req XMLRequest) ([]byte, error) {
	result, err := wireSignWSSE{
		Alias:            req.Alias,
		XML:              req.XML,
		NodeID:           req.SignNodeID,
		Canonicalization: req.Canonicalization,
		SkipTime:         req.SkipTime,
	}.call(c)
	if err != nil {
		return nil, err
	}

	return c.decodeSignedXML(req, wireSignXMLReply{XML: result.XML, Previous: "0", Inserted: "0"}, true)
}

func (c *Operation) XMLCertificates(xml []byte) ([]*x509.Certificate, error) {
	reply, err := wireGetCertFromXML{XML: xml}.call(c)
	if err != nil {
		return nil, err
	}

	return c.certificates(reply.Certificates...)
}

func (c *Operation) GetSigAlgFromXML(xml []byte) (string, error) {
	result, err := wireGetSigAlgFromXML{
		XML: xml,
	}.call(c)

	return result.Algorithm, err
}
