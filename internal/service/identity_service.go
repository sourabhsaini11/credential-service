package service

import (
	"context"
	"encoding/json"
	"fmt"

	"credential-service/internal/credential"
)

// invalidCredentialError preserves validateFn's own message (which is
// already prefixed with credential.ErrInvalidCredID's text, e.g. "invalid
// credential id: invalid PAN format") while still satisfying
// errors.Is(err, credential.ErrInvalidCredID) via Unwrap — avoids the
// double-prefixed message that fmt.Errorf("%w: %s", ErrInvalidCredID, ...)
// would produce.
type invalidCredentialError struct {
	msg string
}

func (e *invalidCredentialError) Error() string { return e.msg }
func (e *invalidCredentialError) Unwrap() error { return credential.ErrInvalidCredID }

type IdentityService struct {
	registry *credential.HandlerRegistry
}

func NewIdentityService(registry *credential.HandlerRegistry) *IdentityService {
	return &IdentityService{registry: registry}
}

// VerifyIdentity proxies a single credential to Digio via the same
// BaseCredential-based handler the async /credential flow uses, and returns
// Digio's response verbatim (see design doc: "The API returns the Digio
// verification response to the request") — extracted byte-for-byte from the
// "response" evidence Process() builds, with no intermediate
// map[string]any round-trip.
func (s *IdentityService) VerifyIdentity(ctx context.Context, credID, credType, name, dob string) (json.RawMessage, error) {
	handler, err := s.registry.Resolve(credType)
	if err != nil {
		return nil, err
	}

	credData, err := json.Marshal(map[string]string{
		"id_no": credID,
		"name":  name,
		"dob":   dob,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal cred_data: %w", err)
	}

	result, err := handler.Process(ctx, credData)
	if err != nil {
		return nil, err
	}

	// No evidences means validateFn rejected the input before any Digio call
	// (e.g. invalid PAN/GST format) — a client error, not an upstream one.
	if len(result.Evidences) == 0 {
		return nil, &invalidCredentialError{msg: result.Error}
	}

	for _, e := range result.Evidences {
		if e.Type != "response" {
			continue
		}
		raw, ok := e.Data.(json.RawMessage)
		if !ok {
			return nil, fmt.Errorf("digio response evidence has unexpected type")
		}
		// Process()'s statusCode>=400 branch never validates the body as
		// JSON (the async evidences pipeline only needs the raw bytes) —
		// but this endpoint must still guarantee it returns valid JSON.
		if !json.Valid(raw) {
			return nil, fmt.Errorf("digio returned a non-JSON response body")
		}
		return raw, nil
	}
	return nil, fmt.Errorf("digio response evidence missing")
}
