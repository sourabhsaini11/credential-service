package credential

import (
	"fmt"

	"credential-service/internal/service/client"
)

type HandlerRegistry struct {
	handlers map[string]CredentialHandler
}

func NewHandlerRegistry(digioClient *client.DigioClient) *HandlerRegistry {
	return &HandlerRegistry{
		handlers: map[string]CredentialHandler{
			"PAN": NewPanHandler(digioClient),
			"GST": NewGstHandler(digioClient),
		},
	}
}

func (r *HandlerRegistry) Resolve(credType string) (CredentialHandler, error) {
	h, ok := r.handlers[credType]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCredType, credType)
	}
	return h, nil
}

var ErrUnsupportedCredType = fmt.Errorf("unsupported credential type")
