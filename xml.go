package kalkan

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/skarm/kalkan/ckalkan"
	"github.com/skarm/kalkan/internal/soap"
)

const (
	xmlnsSOAP   = soap.EnvelopeNamespace
	xmlnsSOAP12 = "http://www.w3.org/2003/05/soap-envelope"
	xmlnsWSU    = soap.WSUNamespace
	xmlnsDSig   = "http://www.w3.org/2000/09/xmldsig#"
	xmlnsXML    = "http://www.w3.org/XML/1998/namespace"

	xmlWhitespaceChars = " \t\r\n"

	// SOAP Body references permit only Exclusive XML Canonicalization so their
	// transforms cannot select a different subset of the referenced body.
	xmlAlgorithmExclusiveCanonicalization = "http://www.w3.org/2001/10/xml-exc-c14n#"
)

// XMLCanonicalization selects the XML canonicalization algorithm passed to
// KalkanCrypt. The zero value selects XMLCanonicalizationInclusive.
type XMLCanonicalization int

const (
	// XMLCanonicalizationInclusive selects inclusive XML canonicalization.
	XMLCanonicalizationInclusive XMLCanonicalization = iota
	// XMLCanonicalizationInclusiveWithComments selects inclusive XML
	// canonicalization and preserves comments.
	XMLCanonicalizationInclusiveWithComments
	// XMLCanonicalizationInclusive11 selects inclusive XML canonicalization 1.1.
	XMLCanonicalizationInclusive11
	// XMLCanonicalizationInclusive11WithComments selects inclusive XML
	// canonicalization 1.1 and preserves comments.
	XMLCanonicalizationInclusive11WithComments
	// XMLCanonicalizationExclusive selects exclusive XML canonicalization.
	XMLCanonicalizationExclusive
	// XMLCanonicalizationExclusiveWithComments selects exclusive XML
	// canonicalization and preserves comments.
	XMLCanonicalizationExclusiveWithComments
)

// SignXMLRequest describes XML signing input.
type SignXMLRequest struct {
	// Alias selects a loaded key alias.
	Alias string
	// XML is a nonempty in-memory document with raw or automatic encoding.
	// File sources and other source encodings are unsupported.
	XML Source
	// SignNodeID is the XML node id passed to KalkanCrypt.
	SignNodeID string
	// ParentSignNode is the parent signature node name passed to KalkanCrypt.
	ParentSignNode string
	// ParentNamespace is the parent signature namespace passed to KalkanCrypt.
	ParentNamespace string
	// Canonicalization selects the XML canonicalization algorithm.
	Canonicalization XMLCanonicalization
	// CertificateTimeCheck controls certificate-time validation.
	CertificateTimeCheck CertificateTimeCheck
}

// VerifyXMLRequest describes XML verification input.
type VerifyXMLRequest struct {
	// Alias is forwarded to KalkanCrypt's VerifyXML alias parameter.
	Alias string
	// XML is a nonempty signed in-memory document with raw or automatic encoding.
	// File sources and other source encodings are unsupported.
	XML Source
	// ExpectedBodyID binds verification to a SOAP Body wsu:Id. It is required for
	// SOAP 1.1 and SOAP 1.2 and must be empty for non-SOAP XML.
	ExpectedBodyID string
	// Canonicalization selects the XML canonicalization algorithm.
	Canonicalization XMLCanonicalization
	// CertificateTimeCheck controls certificate-time validation.
	CertificateTimeCheck CertificateTimeCheck
}

// SignWSSERequest describes WS-Security XML signing input.
type SignWSSERequest struct {
	// Alias selects a loaded key alias.
	Alias string
	// XML is a full SOAP envelope or a payload for a new envelope when WrapSOAP is true.
	// It must be a nonempty in-memory source with raw or automatic encoding.
	// The client rejects file sources.
	XML Source
	// BodyID is the wsu:Id value of the SOAP Body that KalkanCrypt signs. It
	// is required whether XML is wrapped by this package or supplied as a full
	// SOAP envelope.
	BodyID string
	// WrapSOAP adds a minimal SOAP envelope to XML before the SDK signs it.
	WrapSOAP bool
	// Canonicalization selects the XML canonicalization algorithm.
	// Select XMLCanonicalizationExclusive for compatibility with VerifyXML's
	// SOAP Body transform policy.
	// Other modes remain available for native consumers.
	Canonicalization XMLCanonicalization
	// CertificateTimeCheck controls certificate-time validation.
	CertificateTimeCheck CertificateTimeCheck
}

// SignedXML contains a signed document returned by [Client.SignXML] or
// [Client.SignWSSE].
type SignedXML struct {
	// XML contains the signed XML document.
	XML []byte
}

// SignXML signs req.XML and returns the signed document.
func (c *Client) SignXML(ctx context.Context, req SignXMLRequest) (*SignedXML, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "alias", value: req.Alias},
		{name: "XML sign node ID", value: req.SignNodeID},
		{name: "XML parent sign node", value: req.ParentSignNode},
		{name: "XML parent namespace", value: req.ParentNamespace},
	} {
		if err := rejectEmbeddedNUL(field.name, field.value); err != nil {
			return nil, err
		}
	}

	input, err := xmlInput(req.XML, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	flags, err := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)
	if err != nil {
		return nil, err
	}

	out, err := withOperationsResult(c, ctx, "SignXML", func(operations xmlOperations) ([]byte, error) {
		return operations.SignXML(ckalkan.SignXMLRequest{
			Alias:           req.Alias,
			Flags:           flags,
			XML:             input,
			SignNodeID:      req.SignNodeID,
			ParentSignNode:  req.ParentSignNode,
			ParentNamespace: req.ParentNamespace,
		})
	})
	if err != nil {
		return nil, err
	}

	return &SignedXML{XML: out}, nil
}

// VerifyXML verifies req.XML and returns native diagnostics.
// A SOAP Body reference can omit Transforms or contain one exclusive
// canonicalization Transform.
// That transform can contain at most one InclusiveNamespaces parameter with a
// PrefixList attribute.
// PrefixList can be empty.
// The client rejects other transform parameters, attributes, and non-whitespace
// text before native verification.
func (c *Client) VerifyXML(ctx context.Context, req VerifyXMLRequest) (*Verification, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := rejectEmbeddedNUL("alias", req.Alias); err != nil {
		return nil, err
	}

	input, err := xmlInput(req.XML, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	flags, err := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)
	if err != nil {
		return nil, err
	}

	if err := validateXMLVerificationStructure(input, req.ExpectedBodyID); err != nil {
		return nil, err
	}

	info, err := withOperationsResult(c, ctx, "VerifyXML", func(operations xmlOperations) (string, error) {
		return operations.VerifyXML(req.Alias, flags, input)
	})
	if err != nil {
		return nil, err
	}

	return &Verification{Info: info}, nil
}

// SignWSSE signs req.XML with WS-Security and returns the signed SOAP document.
func (c *Client) SignWSSE(ctx context.Context, req SignWSSERequest) (*SignedXML, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := rejectEmbeddedNUL("alias", req.Alias); err != nil {
		return nil, err
	}

	input, err := xmlInput(req.XML, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	bodyID := req.BodyID
	if req.WrapSOAP {
		input, err = wrapSOAPBody(input, bodyID, c.configuredMaxInputSize())
		if err != nil {
			return nil, err
		}
	} else if err := validateSOAPBodyID(bodyID); err != nil {
		return nil, err
	}

	flags, err := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)
	if err != nil {
		return nil, err
	}

	out, err := withOperationsResult(c, ctx, "SignWSSE", func(operations xmlOperations) ([]byte, error) {
		return operations.SignWSSE(ckalkan.SignWSSERequest{
			Alias:      req.Alias,
			Flags:      flags,
			XML:        input,
			SignNodeID: bodyID,
		})
	})
	if err != nil {
		return nil, err
	}

	return &SignedXML{XML: out}, nil
}

func wrapSOAPBody(payload []byte, id string, maxSize int64) ([]byte, error) {
	logicalLen, limit := soap.Size(payload, id, maxSize)
	if err := validateInputSize(logicalLen, "WSSE XML input", limit); err != nil {
		return nil, err
	}

	if err := validateSOAPBodyID(id); err != nil {
		return nil, err
	}

	if err := validateSingleXMLElement(payload); err != nil {
		return nil, err
	}

	out := make([]byte, 0, logicalLen+1)
	out = append(out, soap.Prefix...)
	out = append(out, id...)
	out = append(out, soap.AfterID...)
	out = append(out, payload...)
	out = append(out, soap.Suffix...)
	out = append(out, 0)

	// Keep the terminator outside the logical XML. The Linux native adapter can
	// reuse this internal buffer instead of allocating and copying it again.
	return out[:logicalLen], nil
}

func validateSOAPBodyID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return fmt.Errorf("%w: SOAP BodyID is required", ErrInvalidInput)
	}

	if id != trimmed {
		return fmt.Errorf("%w: SOAP BodyID must be a valid XML ID/NCName", ErrInvalidInput)
	}

	if !isXMLNCName(id) {
		return fmt.Errorf("%w: SOAP BodyID must be a valid XML ID/NCName", ErrInvalidInput)
	}

	return nil
}

func isXMLNCName(value string) bool {
	if value == "" || !utf8.ValidString(value) {
		return false
	}

	first, size := utf8.DecodeRuneInString(value)
	if !isXMLNameStart(first) {
		return false
	}

	for _, r := range value[size:] {
		if !isXMLNameChar(r) {
			return false
		}
	}

	return true
}

func isXMLNameStart(r rune) bool {
	// XML 1.0 (Fifth Edition) NameStartChar ranges, excluding the colon that
	// NCName does not permit.
	return r == '_' ||
		'A' <= r && r <= 'Z' ||
		'a' <= r && r <= 'z' ||
		0xC0 <= r && r <= 0xD6 ||
		0xD8 <= r && r <= 0xF6 ||
		0xF8 <= r && r <= 0x2FF ||
		0x370 <= r && r <= 0x37D ||
		0x37F <= r && r <= 0x1FFF ||
		0x200C <= r && r <= 0x200D ||
		0x2070 <= r && r <= 0x218F ||
		0x2C00 <= r && r <= 0x2FEF ||
		0x3001 <= r && r <= 0xD7FF ||
		0xF900 <= r && r <= 0xFDCF ||
		0xFDF0 <= r && r <= 0xFFFD ||
		0x10000 <= r && r <= 0xEFFFF
}

func isXMLNameChar(r rune) bool {
	return isXMLNameStart(r) ||
		'0' <= r && r <= '9' ||
		r == '-' || r == '.' || r == 0xB7 ||
		0x300 <= r && r <= 0x36F ||
		0x203F <= r && r <= 0x2040
}

func validateSingleXMLElement(payload []byte) error {
	if len(bytes.TrimSpace(payload)) == 0 {
		return fmt.Errorf("%w: SOAP payload is empty", ErrInvalidInput)
	}

	decoder := xml.NewDecoder(bytes.NewReader(payload))

	var (
		roots int
		depth int
	)

	for {
		start := decoder.InputOffset()

		token, err := decoder.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			return fmt.Errorf("%w: SOAP payload must be a well-formed XML element: %w", ErrInvalidInput, err)
		}

		switch value := token.(type) {
		case xml.StartElement:
			if err := validateUniqueXMLAttributes(value); err != nil {
				return err
			}

			if depth == 0 {
				roots++
				if roots > 1 {
					return fmt.Errorf("%w: SOAP payload must be a single XML element", ErrInvalidInput)
				}
			}

			depth++
		case xml.EndElement:
			if depth == 0 {
				return fmt.Errorf("%w: SOAP payload must be a well-formed XML element", ErrInvalidInput)
			}

			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.Trim(payload[start:decoder.InputOffset()], xmlWhitespaceChars)) > 0 {
				if roots == 0 {
					return fmt.Errorf("%w: SOAP payload must be a single XML element", ErrInvalidInput)
				}

				return fmt.Errorf("%w: SOAP payload must not contain trailing text", ErrInvalidInput)
			}
		case xml.ProcInst, xml.Directive:
			return fmt.Errorf("%w: SOAP payload must not contain processing instructions or directives", ErrInvalidInput)
		case xml.Comment:
			if depth == 0 {
				return fmt.Errorf("%w: SOAP payload must be a single XML element", ErrInvalidInput)
			}
		}
	}

	if roots != 1 || depth != 0 {
		return fmt.Errorf("%w: SOAP payload must be a single XML element", ErrInvalidInput)
	}

	return nil
}

type soapVerificationState struct {
	documentElementCount   int
	root                   xml.Name
	soapBodyCount          int
	directSOAPBodyCount    int
	expectedBodyCount      int
	expectedIDCount        int
	signatureCount         int
	signedInfoCount        int
	directSignedInfoCount  int
	expectedReferenceCount int
}

// soapBodyReferenceTransformState tracks depth and counts within the expected
// Body reference.
// Initialize inactive depth markers to -1.
type soapBodyReferenceTransformState struct {
	referenceDepth           int
	transformsDepth          int
	transformDepth           int
	transformsContainerCount int
	transformElementCount    int
	inclusiveNamespacesCount int
}

type xmlDocumentPreamble struct {
	hasDirective             bool
	hasProcessingInstruction bool
	misplacedDeclaration     bool
	hasNonWhitespaceText     bool
}

// validateXMLVerificationStructure checks SOAP signature references before
// native verification.
// SOAP requires expectedID and a strict structural scan.
// The native verifier handles non-SOAP XML without expectedID.
func validateXMLVerificationStructure(document []byte, expectedID string) error {
	if expectedID != "" {
		if err := validateSOAPBodyID(expectedID); err != nil {
			return err
		}
	}

	// A UTF-8 BOM marks the encoding before the document element.
	// Remove it from this scan view only.
	// Native verification receives the original bytes.
	// A BOM elsewhere remains ordinary character data.
	document = bytes.TrimPrefix(document, []byte{0xef, 0xbb, 0xbf})
	decoder := xml.NewDecoder(bytes.NewReader(document))

	rootElement, preamble, err := scanXMLDocumentRoot(decoder, document)
	if err != nil {
		// Preserve native verification semantics for non-SOAP XML with a
		// non-UTF-8 encoding declaration. SOAP input must remain valid for the
		// strict decoder used by structural verification.
		root, rootErr := xmlDocumentRoot(document)
		if rootErr != nil {
			return rootErr
		}

		isSOAP, rootErr := validateXMLVerificationRoot(root, expectedID)
		if rootErr != nil {
			return rootErr
		}

		if !isSOAP {
			return nil
		}

		return err
	}

	isSOAP, err := validateXMLVerificationRoot(rootElement.Name, expectedID)
	if err != nil {
		return err
	}

	if !isSOAP {
		return nil
	}

	if preamble.misplacedDeclaration {
		return fmt.Errorf("%w: misplaced XML declaration", ErrInvalidInput)
	}

	if rootElement.Name.Space == xmlnsSOAP && preamble.hasProcessingInstruction {
		return fmt.Errorf("%w: SOAP 1.1 forbids processing instructions", ErrInvalidInput)
	}

	if preamble.hasDirective {
		return fmt.Errorf("%w: signed XML directives and DTDs are not allowed", ErrInvalidInput)
	}

	if preamble.hasNonWhitespaceText {
		return fmt.Errorf("%w: signed XML must not contain text outside the document element", ErrInvalidInput)
	}

	state, err := collectSOAPVerificationState(decoder, document, rootElement, expectedID)
	if err != nil {
		return err
	}

	return validateSOAPVerificationState(state, expectedID)
}

func validateXMLVerificationRoot(root xml.Name, expectedID string) (bool, error) {
	if !isSOAPEnvelope(root) {
		if expectedID != "" {
			return false, fmt.Errorf("%w: ExpectedBodyID requires a SOAP 1.1 or SOAP 1.2 Envelope", ErrInvalidInput)
		}

		// Non-SOAP XML retains native verification semantics.
		return false, nil
	}

	if expectedID == "" {
		return true, fmt.Errorf("%w: ExpectedBodyID is required for SOAP verification", ErrInvalidInput)
	}

	return true, nil
}

func scanXMLDocumentRoot(decoder *xml.Decoder, document []byte) (xml.StartElement, xmlDocumentPreamble, error) {
	var preamble xmlDocumentPreamble

	for {
		start := decoder.InputOffset()

		token, err := decoder.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return xml.StartElement{}, xmlDocumentPreamble{}, fmt.Errorf("%w: signed XML has no document element", ErrInvalidInput)
			}

			return xml.StartElement{}, xmlDocumentPreamble{}, fmt.Errorf("%w: signed XML must be well-formed: %w", ErrInvalidInput, err)
		}

		switch tok := token.(type) {
		case xml.StartElement:
			return tok, preamble, nil
		case xml.CharData:
			preamble.hasNonWhitespaceText = preamble.hasNonWhitespaceText || len(bytes.Trim(document[start:decoder.InputOffset()], xmlWhitespaceChars)) != 0
		case xml.ProcInst:
			// encoding/xml also reports the leading XML declaration as a PI.
			if strings.EqualFold(tok.Target, "xml") {
				preamble.misplacedDeclaration = start != 0 || tok.Target != "xml"
			} else {
				preamble.hasProcessingInstruction = true
			}
		case xml.Directive:
			preamble.hasDirective = true
		}
	}
}

func validateSOAPVerificationState(state soapVerificationState, expectedID string) error {
	if state.documentElementCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one document element, got %d", ErrInvalidInput, state.documentElementCount)
	}

	if state.signatureCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one ds:Signature, got %d", ErrInvalidInput, state.signatureCount)
	}

	if state.signedInfoCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one ds:SignedInfo, got %d", ErrInvalidInput, state.signedInfoCount)
	}

	if state.directSignedInfoCount != 1 {
		return fmt.Errorf("%w: the ds:SignedInfo must be a direct child of ds:Signature", ErrInvalidInput)
	}

	if state.soapBodyCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one SOAP Body, got %d", ErrInvalidInput, state.soapBodyCount)
	}

	if state.directSOAPBodyCount != 1 {
		return fmt.Errorf("%w: signed XML SOAP Body must be the direct child of the SOAP Envelope", ErrInvalidInput)
	}

	if state.expectedIDCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one XML ID with value %q, got %d", ErrInvalidInput, expectedID, state.expectedIDCount)
	}

	if state.expectedBodyCount != 1 {
		return fmt.Errorf("%w: signed XML SOAP Body must have wsu:Id %q", ErrInvalidInput, expectedID)
	}

	if state.expectedReferenceCount != 1 {
		return fmt.Errorf("%w: signed XML must contain exactly one direct ds:Reference URI=\"#%s\", got %d", ErrInvalidInput, expectedID, state.expectedReferenceCount)
	}

	return nil
}

func xmlDocumentRoot(document []byte) (xml.Name, error) {
	decoder := xml.NewDecoder(bytes.NewReader(document))
	// Treat declared ASCII-compatible encodings as byte-compatible during the
	// ASCII root tag scan.
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) {
		return input, nil
	}

	start, _, err := scanXMLDocumentRoot(decoder, document)
	if err != nil {
		return xml.Name{}, err
	}

	return start.Name, nil
}

func collectSOAPVerificationState(decoder *xml.Decoder, document []byte, root xml.StartElement, expectedID string) (soapVerificationState, error) {
	var (
		state          soapVerificationState
		transformState = soapBodyReferenceTransformState{
			referenceDepth:  -1,
			transformsDepth: -1,
			transformDepth:  -1,
		}
		stack = make([]xml.Name, 0, 16)
	)

	if err := observeXMLVerificationStart(&state, &transformState, root, expectedID, stack); err != nil {
		return soapVerificationState{}, err
	}

	stack = append(stack, root.Name)

	for {
		start := decoder.InputOffset()

		token, err := decoder.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			return soapVerificationState{}, fmt.Errorf("%w: signed XML must be well-formed: %w", ErrInvalidInput, err)
		}

		switch tok := token.(type) {
		case xml.StartElement:
			if err := observeXMLVerificationStart(&state, &transformState, tok, expectedID, stack); err != nil {
				return soapVerificationState{}, err
			}

			stack = append(stack, tok.Name)
		case xml.EndElement:
			if len(stack) > 0 {
				if err := transformState.observeEnd(len(stack) - 1); err != nil {
					return soapVerificationState{}, err
				}

				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if err := transformState.observeCharData(tok); err != nil {
				return soapVerificationState{}, err
			}

			if len(stack) == 0 && len(bytes.Trim(document[start:decoder.InputOffset()], xmlWhitespaceChars)) != 0 {
				return soapVerificationState{}, fmt.Errorf("%w: signed XML must not contain text outside the document element", ErrInvalidInput)
			}
		case xml.ProcInst:
			if root.Name.Space == xmlnsSOAP || strings.EqualFold(tok.Target, "xml") {
				return soapVerificationState{}, fmt.Errorf("%w: unexpected processing instruction in SOAP message", ErrInvalidInput)
			}
		case xml.Directive:
			return soapVerificationState{}, fmt.Errorf("%w: signed XML directives and DTDs are not allowed", ErrInvalidInput)
		default:
			continue
		}
	}

	return state, nil
}

func observeXMLVerificationStart(state *soapVerificationState, transformState *soapBodyReferenceTransformState, start xml.StartElement, expectedID string, stack []xml.Name) error {
	if err := validateUniqueXMLAttributes(start); err != nil {
		return err
	}

	if err := transformState.observeStart(start, expectedID, stack); err != nil {
		return err
	}

	observeXMLVerificationElement(state, start, expectedID, stack)

	return nil
}

func (state *soapBodyReferenceTransformState) observeStart(start xml.StartElement, expectedID string, ancestors []xml.Name) error {
	depth := len(ancestors)
	if state.referenceDepth < 0 {
		if isDirectExpectedSOAPBodyReference(start, expectedID, ancestors) {
			state.referenceDepth = depth
			state.transformsDepth = -1
			state.transformDepth = -1
			state.transformsContainerCount = 0
			state.transformElementCount = 0
			state.inclusiveNamespacesCount = 0
		}

		return nil
	}

	if state.transformDepth >= 0 && depth > state.transformDepth {
		return state.observeParameter(start, depth)
	}

	if isDSigReference(start.Name) {
		return fmt.Errorf("%w: SOAP Body ds:Reference must not contain a nested ds:Reference", ErrInvalidInput)
	}

	if start.Name.Local == "Transforms" {
		if start.Name.Space != xmlnsDSig {
			return fmt.Errorf("%w: SOAP Body reference Transforms must use the XML Signature namespace", ErrInvalidInput)
		}

		if depth != state.referenceDepth+1 {
			return fmt.Errorf("%w: ds:Transforms must be a direct child of the SOAP Body ds:Reference", ErrInvalidInput)
		}

		state.transformsContainerCount++
		if state.transformsContainerCount > 1 {
			return fmt.Errorf("%w: SOAP Body ds:Reference must contain at most one direct ds:Transforms", ErrInvalidInput)
		}

		state.transformsDepth = depth

		return nil
	}

	if start.Name.Local == "Transform" {
		if start.Name.Space != xmlnsDSig {
			if state.transformsDepth >= 0 && depth == state.transformsDepth+1 {
				return fmt.Errorf("%w: SOAP Body ds:Transforms may contain only direct ds:Transform elements", ErrInvalidInput)
			}

			return fmt.Errorf("%w: SOAP Body reference Transform must use the XML Signature namespace", ErrInvalidInput)
		}

		if state.transformsDepth < 0 || depth != state.transformsDepth+1 ||
			len(ancestors) == 0 || !isDSigTransforms(ancestors[len(ancestors)-1]) {
			return fmt.Errorf("%w: ds:Transform must be a direct child of ds:Transforms", ErrInvalidInput)
		}

		state.transformElementCount++

		algorithm := xmlAlgorithmAttribute(start)
		if state.transformElementCount == 1 {
			if algorithm == "" {
				return fmt.Errorf("%w: SOAP Body ds:Transform Algorithm must not be empty", ErrInvalidInput)
			}

			if algorithm != xmlAlgorithmExclusiveCanonicalization {
				return fmt.Errorf("%w: ds:Transform Algorithm is not allowed for the SOAP Body reference; only %q is supported", ErrInvalidInput, xmlAlgorithmExclusiveCanonicalization)
			}
		}

		if err := validateSOAPBodyTransformAttributes(start); err != nil {
			return err
		}

		state.transformDepth = depth

		return nil
	}

	if state.transformsDepth >= 0 && depth == state.transformsDepth+1 {
		return fmt.Errorf("%w: SOAP Body ds:Transforms may contain only direct ds:Transform elements", ErrInvalidInput)
	}

	return nil
}

func (state *soapBodyReferenceTransformState) observeParameter(start xml.StartElement, depth int) error {
	if depth != state.transformDepth+1 || !isExclusiveCanonicalizationParameter(start.Name) {
		return fmt.Errorf("%w: SOAP Body ds:Transform contains an unsupported child element", ErrInvalidInput)
	}

	state.inclusiveNamespacesCount++
	if state.inclusiveNamespacesCount > 1 {
		return fmt.Errorf("%w: SOAP Body exclusive canonicalization Transform must contain at most one InclusiveNamespaces parameter", ErrInvalidInput)
	}

	if err := validateInclusiveNamespacesAttributes(start); err != nil {
		return err
	}

	return nil
}

func (state *soapBodyReferenceTransformState) observeEnd(depth int) error {
	if depth == state.transformDepth {
		state.transformDepth = -1
	}

	if depth == state.transformsDepth {
		state.transformsDepth = -1
	}

	if depth != state.referenceDepth {
		return nil
	}

	err := state.validate()
	state.referenceDepth = -1
	state.transformsDepth = -1
	state.transformDepth = -1
	state.inclusiveNamespacesCount = 0

	return err
}

func (state *soapBodyReferenceTransformState) observeCharData(data xml.CharData) error {
	if state.transformsDepth < 0 || len(bytes.Trim(data, xmlWhitespaceChars)) == 0 {
		return nil
	}

	if state.transformDepth >= 0 {
		return fmt.Errorf("%w: SOAP Body ds:Transform must not contain text content", ErrInvalidInput)
	}

	return fmt.Errorf("%w: SOAP Body ds:Transforms may contain only direct ds:Transform elements", ErrInvalidInput)
}

func (state *soapBodyReferenceTransformState) validate() error {
	if state.transformsContainerCount == 0 {
		return nil
	}

	if state.transformElementCount != 1 {
		return fmt.Errorf("%w: SOAP Body ds:Transforms must contain exactly one direct ds:Transform, got %d", ErrInvalidInput, state.transformElementCount)
	}

	// KalkanCrypt controls CanonicalizationMethod, DigestMethod, and
	// SignatureMethod.
	// Supported algorithms depend on the SDK installation.
	// This wrapper restricts transforms only.
	return nil
}

func observeXMLVerificationElement(state *soapVerificationState, start xml.StartElement, expectedID string, ancestors []xml.Name) {
	depth := len(ancestors)
	if depth == 0 {
		state.documentElementCount++
		if state.documentElementCount == 1 {
			state.root = start.Name
		}
	}

	state.expectedIDCount += matchingXMLIDCount(start, expectedID)
	if isDSigSignature(start.Name) {
		state.signatureCount++
	}

	if isDSigSignedInfo(start.Name) {
		state.signedInfoCount++
		if depth > 0 && isDSigSignature(ancestors[depth-1]) {
			state.directSignedInfoCount++
		}
	}

	if isDirectExpectedSOAPBodyReference(start, expectedID, ancestors) {
		state.expectedReferenceCount++
	}

	if !isSOAPBody(start.Name) {
		return
	}

	state.soapBodyCount++
	if len(ancestors) != 1 || !isSOAPEnvelope(state.root) || start.Name.Space != state.root.Space {
		return
	}

	state.directSOAPBodyCount++
	if hasWSUID(start, expectedID) {
		state.expectedBodyCount++
	}
}

func isSOAPEnvelope(name xml.Name) bool {
	return name.Local == "Envelope" && (name.Space == xmlnsSOAP || name.Space == xmlnsSOAP12)
}

func isSOAPBody(name xml.Name) bool {
	return name.Local == "Body" && (name.Space == xmlnsSOAP || name.Space == xmlnsSOAP12)
}

func isDSigReference(name xml.Name) bool {
	return name.Local == "Reference" && name.Space == xmlnsDSig
}

func isDSigSignature(name xml.Name) bool {
	return name.Local == "Signature" && name.Space == xmlnsDSig
}

func isDSigSignedInfo(name xml.Name) bool {
	return name.Local == "SignedInfo" && name.Space == xmlnsDSig
}

func isDSigTransforms(name xml.Name) bool {
	return name.Local == "Transforms" && name.Space == xmlnsDSig
}

func isDirectExpectedSOAPBodyReference(start xml.StartElement, expectedID string, ancestors []xml.Name) bool {
	depth := len(ancestors)

	return isDSigReference(start.Name) && depth >= 2 &&
		isDSigSignedInfo(ancestors[depth-1]) && isDSigSignature(ancestors[depth-2]) &&
		referenceURI(start) == "#"+expectedID
}

func hasWSUID(start xml.StartElement, id string) bool {
	for _, attr := range start.Attr {
		if attr.Name.Space == xmlnsWSU && attr.Name.Local == "Id" &&
			attr.Value == id {
			return true
		}
	}

	return false
}

func matchingXMLIDCount(start xml.StartElement, id string) int {
	if id == "" {
		return 0
	}

	count := 0

	for _, attr := range start.Attr {
		if isXMLNamespaceDeclaration(attr.Name) {
			continue
		}

		// KalkanCrypt can resolve these local names in arbitrary namespaces.
		// Count normalized collisions conservatively, while hasWSUID requires
		// the Body itself to carry the exact ID referenced by the signature.
		switch attr.Name.Local {
		case "Id", "ID", "id":
			if strings.Trim(attr.Value, xmlWhitespaceChars) == id {
				count++
			}
		}
	}

	return count
}

func referenceURI(start xml.StartElement) string {
	for _, attr := range start.Attr {
		if attr.Name.Space == "" && attr.Name.Local == "URI" {
			return attr.Value
		}
	}

	return ""
}

func xmlAlgorithmAttribute(start xml.StartElement) string {
	for _, attr := range start.Attr {
		if attr.Name.Space == "" && attr.Name.Local == "Algorithm" {
			return attr.Value
		}
	}

	return ""
}

func isExclusiveCanonicalizationParameter(name xml.Name) bool {
	return name.Space == xmlAlgorithmExclusiveCanonicalization && name.Local == "InclusiveNamespaces"
}

func validateInclusiveNamespacesAttributes(start xml.StartElement) error {
	hasPrefixList := false

	for _, attr := range start.Attr {
		if attr.Name.Space == "" && attr.Name.Local == "PrefixList" {
			hasPrefixList = true
			continue
		}

		if isXMLNamespaceDeclaration(attr.Name) {
			continue
		}

		return fmt.Errorf("%w: SOAP Body InclusiveNamespaces contains unsupported attribute %q", ErrInvalidInput, attr.Name.Local)
	}

	// Exclusive C14N permits an empty list: no additional namespace prefixes
	// are included. The parameter's presence must not change that behavior.
	if !hasPrefixList {
		return fmt.Errorf("%w: SOAP Body InclusiveNamespaces requires a PrefixList attribute", ErrInvalidInput)
	}

	return nil
}

func validateSOAPBodyTransformAttributes(start xml.StartElement) error {
	for _, attr := range start.Attr {
		if attr.Name.Space == "" && attr.Name.Local == "Algorithm" {
			continue
		}

		if isXMLNamespaceDeclaration(attr.Name) {
			continue
		}

		return fmt.Errorf("%w: SOAP Body ds:Transform contains unsupported attribute %q", ErrInvalidInput, attr.Name.Local)
	}

	return nil
}

func isXMLNamespaceDeclaration(name xml.Name) bool {
	return name.Space == "xmlns" || name.Space == "" && name.Local == "xmlns"
}

func validateUniqueXMLAttributes(start xml.StartElement) error {
	// Eight attributes cap the allocation-free path at 28 comparisons. Larger
	// elements use a map so adversarial input cannot cause quadratic work.
	const maxLinearAttributeCount = 8

	if len(start.Attr) <= maxLinearAttributeCount {
		for index, attr := range start.Attr {
			for previous := range index {
				if attr.Name == start.Attr[previous].Name {
					return fmt.Errorf("%w: XML element %q contains duplicate attribute %q", ErrInvalidInput, start.Name.Local, attr.Name.Local)
				}
			}
		}

		return nil
	}

	seen := make(map[xml.Name]struct{}, len(start.Attr))
	for _, attr := range start.Attr {
		if _, ok := seen[attr.Name]; ok {
			return fmt.Errorf("%w: XML element %q contains duplicate attribute %q", ErrInvalidInput, start.Name.Local, attr.Name.Local)
		}

		seen[attr.Name] = struct{}{}
	}

	return nil
}

func xmlInput(source Source, maxInputSize int64) ([]byte, error) {
	if !source.isSet() {
		return nil, fmt.Errorf("%w: XML source is required", ErrInvalidInput)
	}

	if source.file {
		return nil, fmt.Errorf("%w: XML file sources are not supported", ErrInvalidInput)
	}

	if err := validateEncoding(source.encoding); err != nil {
		return nil, err
	}

	switch source.encoding {
	case EncodingAuto, EncodingRaw:
	default:
		return nil, fmt.Errorf("%w: XML source encoding %d is not supported", ErrInvalidInput, source.encoding)
	}

	if err := validateMemorySourceSize(source, "XML input", maxInputSize); err != nil {
		return nil, err
	}

	input, err := source.bytesOrPath()
	if err != nil {
		return nil, err
	}

	if len(bytes.TrimSpace(input)) == 0 {
		return nil, fmt.Errorf("%w: XML input is empty", ErrInvalidInput)
	}

	return input, nil
}

func xmlSignatureFlags(canonicalization XMLCanonicalization, check CertificateTimeCheck) (ckalkan.Flag, error) {
	flags, err := xmlCanonicalizationFlag(canonicalization)
	if err != nil {
		return 0, err
	}

	checkFlags, err := certificateTimeCheckFlag(check)
	if err != nil {
		return 0, err
	}

	return flags | checkFlags, nil
}

func xmlCanonicalizationFlag(canonicalization XMLCanonicalization) (ckalkan.Flag, error) {
	switch canonicalization {
	case XMLCanonicalizationInclusive:
		return ckalkan.XMLInclC14N, nil
	case XMLCanonicalizationInclusiveWithComments:
		return ckalkan.XMLInclC14NComment, nil
	case XMLCanonicalizationInclusive11:
		return ckalkan.XMLInclC14N11, nil
	case XMLCanonicalizationInclusive11WithComments:
		return ckalkan.XMLInclC14N11Comment, nil
	case XMLCanonicalizationExclusive:
		return ckalkan.XMLExclC14N, nil
	case XMLCanonicalizationExclusiveWithComments:
		return ckalkan.XMLExclC14NComment, nil
	default:
		return 0, fmt.Errorf("%w: unknown XML canonicalization %d", ErrInvalidInput, canonicalization)
	}
}
