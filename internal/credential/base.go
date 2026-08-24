package credential

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"credential-service/internal/service/client"
)

// BaseCredential owns the shared processing pipeline.
// Concrete credential types (PAN, GST) compose this and provide type-specific behavior.
type BaseCredential struct {
	client   *client.DigioClient
	endpoint string
	credType string

	validateFn  func(json.RawMessage) error
	buildReqFn  func(json.RawMessage) (any, error)
	parseRespFn func([]byte) (*VerificationResult, error)
}

type BaseConfig struct {
	Client   *client.DigioClient
	Endpoint string
	CredType string

	ValidateFn  func(json.RawMessage) error
	BuildReqFn  func(json.RawMessage) (any, error)
	ParseRespFn func([]byte) (*VerificationResult, error)
}

func NewBaseCredential(cfg BaseConfig) *BaseCredential {
	return &BaseCredential{
		client:      cfg.Client,
		endpoint:    cfg.Endpoint,
		credType:    cfg.CredType,
		validateFn:  cfg.ValidateFn,
		buildReqFn:  cfg.BuildReqFn,
		parseRespFn: cfg.ParseRespFn,
	}
}

func (b *BaseCredential) CredType() string {
	return b.credType
}

func (b *BaseCredential) ValidateCredData(data json.RawMessage) error {
	return b.validateFn(data)
}

func (b *BaseCredential) BuildDigioRequest(data json.RawMessage) (any, error) {
	return b.buildReqFn(data)
}

func (b *BaseCredential) ParseDigioResponse(body []byte) (*VerificationResult, error) {
	return b.parseRespFn(body)
}

func (b *BaseCredential) Process(ctx context.Context, data json.RawMessage) (*VerificationResult, error) {
	if err := b.validateFn(data); err != nil {
		return &VerificationResult{Success: false, Error: err.Error()}, nil
	}

	payload, err := b.buildReqFn(data)
	if err != nil {
		return nil, fmt.Errorf("build digio request: %w", err)
	}

	body, statusCode, err := b.client.Post(ctx, b.endpoint, payload)
	if err != nil {
		return nil, fmt.Errorf("digio call failed: %w", err)
	}

	requestJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal digio request: %w", err)
	}
	evidences := []Evidence{
		{Type: "request", Data: json.RawMessage(requestJSON)},
		{Type: "response", Data: json.RawMessage(body)},
	}

	if statusCode >= http.StatusBadRequest {
		return &VerificationResult{
			Success:   false,
			Error:     fmt.Sprintf("digio returned status %d: %s", statusCode, string(body)),
			Evidences: evidences,
		}, nil
	}

	result, err := b.parseRespFn(body)
	if err != nil {
		return nil, err
	}
	result.Evidences = evidences
	return result, nil
}
