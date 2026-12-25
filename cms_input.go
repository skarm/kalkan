package kalkan

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/skarm/kalkan/internal/cmsinput"
	"github.com/skarm/kalkan/internal/fileinput"
	"github.com/skarm/kalkan/internal/peminput"
)

// preparedCMS is the backend contract. For explicit appends both sources
// contain the checked in-memory bytes, independent of the original encoding.
type preparedCMS SignCMSRequest

func prepareCMS(ctx context.Context, req SignCMSRequest, limit int64) (preparedCMS, error) {
	if err := rejectEmbeddedNUL("alias", req.Alias); err != nil {
		return preparedCMS{}, err
	}

	if !req.Data.isSet() {
		return preparedCMS{}, fmt.Errorf("%w: CMS data is required", ErrInvalidInput)
	}

	if err := validateEncoding(req.Data.encoding); err != nil {
		return preparedCMS{}, err
	}

	if err := validateMemorySourceSize(req.Data, "CMS data", limit); err != nil {
		return preparedCMS{}, err
	}

	if _, err := req.Data.bytesOrPath(); err != nil {
		return preparedCMS{}, err
	}

	if err := validateSigningOptions(req.OutputFormat, req.CertificateTimeCheck); err != nil {
		return preparedCMS{}, err
	}

	limit = fileinput.FieldLimit(limit)

	existing, err := existingCMSInput(req.ExistingSignature, limit)
	if err != nil {
		return preparedCMS{}, err
	}

	if len(existing) == 0 {
		return preparedCMS(req), nil
	}

	data, err := cmsAppendData(ctx, req.Data, limit)
	if err != nil {
		return preparedCMS{}, err
	}

	if err := cmsinput.Check(existing, data.data, req.Detached); err != nil {
		return preparedCMS{}, fmt.Errorf("%w: existing CMS: %w", ErrInvalidInput, err)
	}

	req.Data = data
	req.ExistingSignature = DER(existing)

	return preparedCMS(req), nil
}

func cmsAppendData(ctx context.Context, source Source, limit int64) (Source, error) {
	// Bound the file as stored before buffering it, including PEM armor.
	limit = fileinput.FieldLimit(limit)
	if err := validateMemorySourceSize(source, "CMS append input", limit); err != nil {
		return Source{}, err
	}

	data := source.data
	if source.file {
		var err error

		data, err = readCMSInputFile(ctx, source.path, limit, true)
		if err != nil {
			return Source{}, err
		}
	}

	switch source.encoding {
	case EncodingBase64:
		decoded, err := base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return Source{}, fmt.Errorf("%w: CMS append payload base64: %w", ErrInvalidInput, err)
		}

		data = decoded
	case EncodingPEM:
		decoded, err := peminput.Decode(data, "")
		if err != nil {
			return Source{}, fmt.Errorf("%w: CMS append payload: %w", ErrInvalidInput, err)
		}

		data = decoded
	}

	if err := validateBytesSize(data, "decoded CMS append data", limit); err != nil {
		return Source{}, err
	}

	return DER(data), nil
}

func existingCMSInput(source Source, limit int64) ([]byte, error) {
	if source.isZero() {
		return nil, nil
	}

	if source.file {
		return nil, fmt.Errorf("%w: existing CMS must be in memory", ErrInvalidInput)
	}

	data, encoding, err := cmsSignatureInput(source, EncodingDER, limit)
	if err != nil {
		return nil, err
	}

	switch encoding {
	case EncodingBase64:
		data, err = base64.StdEncoding.DecodeString(string(data))
	case EncodingPEM:
		data, err = peminput.Decode(data, "")
	}

	if err != nil {
		return nil, fmt.Errorf("%w: existing CMS: %w", ErrInvalidInput, err)
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("%w: existing CMS is empty", ErrInvalidInput)
	}

	if err := validateBytesSize(data, "decoded existing CMS", limit); err != nil {
		return nil, err
	}

	return data, nil
}

// Both extraction operations require CMS contents even when the SDK accepts
// a file flag. Read once before acquiring the gate so all lookups see the same bytes.
func cmsExtractionInput(ctx context.Context, source Source, limit int64) (Source, error) {
	value, encoding, err := cmsSignatureInput(source, EncodingDER, limit)
	if err != nil {
		return Source{}, err
	}

	if source.file {
		value, err = readCMSInputFile(ctx, string(value), limit, false)
		if err != nil {
			return Source{}, err
		}

		if len(value) == 0 {
			return Source{}, fmt.Errorf("%w: CMS signature is empty", ErrInvalidInput)
		}
	}

	return Bytes(value).WithEncoding(encoding), nil
}

func cmsSignatureInput(source Source, fallback Encoding, maxInputSize int64) ([]byte, Encoding, error) {
	if source.isZero() {
		return nil, 0, fmt.Errorf("%w: CMS signature is required", ErrInvalidInput)
	}

	if err := validateMemorySourceSize(source, "CMS signature", maxInputSize); err != nil {
		return nil, 0, err
	}

	value, err := source.bytesOrPath()
	if err != nil {
		return nil, 0, err
	}

	if !source.file && len(value) == 0 {
		return nil, 0, fmt.Errorf("%w: CMS signature is empty", ErrInvalidInput)
	}

	encoding := effectiveEncoding(source, fallback)
	switch encoding {
	case EncodingAuto, EncodingRaw, EncodingDER:
		return value, EncodingDER, nil
	case EncodingBase64:
		return value, EncodingBase64, nil
	case EncodingPEM:
		return value, EncodingPEM, nil
	default:
		return nil, 0, fmt.Errorf("%w: unknown CMS signature encoding %d", ErrInvalidInput, encoding)
	}
}

func validateCMSData(source Source, maxInputSize int64) error {
	if source.isZero() {
		return nil
	}

	if err := validateMemorySourceSize(source, "detached CMS data", maxInputSize); err != nil {
		return err
	}

	if _, err := source.bytesOrPath(); err != nil {
		return err
	}

	encoding := effectiveEncoding(source, EncodingRaw)
	switch encoding {
	case EncodingRaw, EncodingBase64:
		return nil
	case EncodingPEM, EncodingDER:
		return fmt.Errorf("%w: detached CMS data encoding %s is not supported by KalkanCrypt; use raw or base64 data", ErrInvalidInput, encodingName(encoding))
	default:
		return fmt.Errorf("%w: unknown CMS data encoding %d", ErrInvalidInput, encoding)
	}
}

// readCMSInputFile checks cancellation between reads and bounds actual bytes,
// including files whose reported size is unavailable. Append payloads
// require regular files; certificate extraction also accepts streams.
func readCMSInputFile(ctx context.Context, path string, maxSize int64, regularOnly bool) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// The stored representation and decoded bytes must both fit a backend field.
	maxSize = fileinput.FieldLimit(maxSize)

	data, err := fileinput.File(ctx, nil, path, maxSize, regularOnly)
	if errors.Is(err, fileinput.ErrInvalid) {
		return nil, fmt.Errorf("%w: CMS input: %w", ErrInvalidInput, err)
	}

	if err != nil {
		return nil, fmt.Errorf("kalkan: read CMS file: %w", err)
	}

	return data, nil
}
