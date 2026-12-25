package javakalkan

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const zipManifestPath = "META-INF/NCAManifest.xml"

type ncaManifest struct {
	XMLName    xml.Name `xml:"NCAManifest"`
	Signatures []struct {
		URI string `xml:"URI,attr"`
	} `xml:"SigReference"`
	Objects []ncaManifestObject `xml:"DataObjectReference"`
}

type ncaManifestObject struct {
	URI    string `xml:"URI,attr"`
	Method struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"DigestMethod"`
	Digest string `xml:"DigestValue"`
}

func parseNCAManifest(entries map[string][]byte) (*ncaManifest, error) {
	var manifest ncaManifest

	data := entries[zipManifestPath]
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: ZIP has no NCAManifest.xml", ErrInvalidInput)
	}

	if err := validateNCAManifestXML(data); err != nil {
		return nil, fmt.Errorf("%w: ZIP manifest: %w", ErrInvalidInput, err)
	}

	if err := xml.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("%w: ZIP manifest: %w", ErrInvalidInput, err)
	}

	if manifest.XMLName.Space != "" || len(manifest.Signatures) != 1 || len(manifest.Objects) == 0 {
		return nil, unsupported("ZIP manifest requires one CMS reference and signed data entries")
	}

	signature := manifest.Signatures[0].URI
	if !safeZIPName(signature) || !strings.HasPrefix(signature, "META-INF/signature-") || !strings.HasSuffix(signature, ".cms") || len(entries[signature]) == 0 {
		return nil, fmt.Errorf("%w: ZIP signature reference", ErrInvalidInput)
	}

	return &manifest, nil
}

const ncaDataObject = "DataObjectReference"

type ncaXMLFrame struct {
	name     string
	children map[string]int
}

func (f *ncaXMLFrame) addChild(name string) error {
	allowed := f.name == "NCAManifest" && (name == "SigReference" || name == ncaDataObject) ||
		f.name == ncaDataObject && (name == "DigestMethod" || name == "DigestValue")
	if !allowed {
		return errors.New("unexpected manifest element")
	}

	f.children[name]++

	limit := 1
	if name == ncaDataObject {
		limit = maxZIPPayloads
	}

	if f.children[name] > limit {
		return errors.New("duplicate or excessive manifest element")
	}

	return nil
}

func (f ncaXMLFrame) complete() bool {
	switch f.name {
	case "NCAManifest":
		return f.children["SigReference"] == 1 && f.children[ncaDataObject] != 0
	case ncaDataObject:
		return f.children["DigestMethod"] == 1 && f.children["DigestValue"] == 1
	default:
		return true
	}
}

func ncaManifestElement(element xml.StartElement) (ncaXMLFrame, error) {
	var result ncaXMLFrame

	if element.Name.Space != "" {
		return result, errors.New("manifest elements must not use namespaces")
	}

	attribute := ""

	switch element.Name.Local {
	case "SigReference", ncaDataObject:
		attribute = "URI"
	case "DigestMethod":
		attribute = "Algorithm"
	}

	if attribute == "" && len(element.Attr) != 0 || attribute != "" &&
		(len(element.Attr) != 1 || element.Attr[0].Name != (xml.Name{Local: attribute})) {
		return result, errors.New("unexpected, duplicate or missing manifest attribute")
	}

	return ncaXMLFrame{name: element.Name.Local, children: make(map[string]int)}, nil
}

// validateNCAManifestXML rejects unknown elements, namespaces and duplicate
// fields that encoding/xml's struct decoder would ignore or overwrite, so
// consumers agree on the signed payload references.
func validateNCAManifestXML(data []byte) error {
	var stack []ncaXMLFrame

	rootSeen, declarationSeen := false, false
	decoder := xml.NewDecoder(bytes.NewReader(data))

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			if !rootSeen || len(stack) != 0 {
				return errors.New("incomplete manifest")
			}

			return nil
		}

		if err != nil {
			return err
		}

		switch token := token.(type) {
		case xml.StartElement:
			current, err := ncaManifestElement(token)
			if err != nil {
				return err
			}

			if len(stack) == 0 {
				if rootSeen || current.name != "NCAManifest" {
					return errors.New("manifest requires one NCAManifest root")
				}

				rootSeen = true
			} else if err := stack[len(stack)-1].addChild(current.name); err != nil {
				return err
			}

			stack = append(stack, current)
		case xml.EndElement:
			if len(stack) == 0 || !stack[len(stack)-1].complete() {
				return errors.New("missing required manifest element")
			}

			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(bytes.TrimSpace(token)) != 0 && (len(stack) == 0 || stack[len(stack)-1].name != "DigestValue") {
				return errors.New("unexpected manifest text")
			}
		case xml.ProcInst:
			if rootSeen || declarationSeen || token.Target != "xml" {
				return errors.New("unsupported manifest processing instruction")
			}

			declarationSeen = true
		case xml.Directive:
			return errors.New("manifest DTDs and directives are forbidden")
		}
	}
}

func (c *Operation) newZIPManifest(contents *zipContents) ([]byte, string, error) {
	if err := contents.validatePayloads(); err != nil {
		return nil, "", err
	}

	entries := contents.files

	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, "", err
	}

	signaturePath := "META-INF/signature-" + hex.EncodeToString(id) + ".cms"
	manifest := ncaManifest{Signatures: []struct {
		URI string `xml:"URI,attr"`
	}{{URI: signaturePath}}}

	for _, name := range sortedZIPNames(entries) {
		digest, err := c.HashData(SHA256, Input{Data: entries[name]})
		if err != nil {
			return nil, "", err
		}

		object := ncaManifestObject{URI: name, Digest: base64.StdEncoding.EncodeToString(digest)}
		object.Method.Algorithm = "http://www.w3.org/2001/04/xmlenc#sha256"
		manifest.Objects = append(manifest.Objects, object)
	}

	encoded, err := xml.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, "", err
	}

	return append([]byte(xml.Header), encoded...), signaturePath, nil
}
