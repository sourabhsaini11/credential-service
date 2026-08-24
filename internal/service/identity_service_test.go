package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"credential-service/internal/credential"
	"credential-service/internal/service"
	"credential-service/internal/service/client"
)

func newTestRegistry(t *testing.T, digioHandler http.HandlerFunc) (*credential.HandlerRegistry, func()) {
	t.Helper()

	server := httptest.NewServer(digioHandler)
	digioClient := client.NewDigioClient(client.DigioConfig{
		BaseURL: server.URL,
		Token:   "test-token",
		Timeout: 5 * time.Second,
	})
	return credential.NewHandlerRegistry(digioClient), server.Close
}

func TestIdentityServiceResolvesPAN(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pan":"ABCDE1234F","category":"Individual","status":"VALID","full_name":"John Doe"}`))
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	body, err := svc.VerifyIdentity(context.Background(), "ABCDE1234F", "PAN", "John Doe", "01/01/1990")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if result["pan"] != "ABCDE1234F" {
		t.Fatalf("unexpected result: %v", result)
	}
}

func TestIdentityServicePassesThroughFieldsBeyondCuratedSet(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pan":"ABCDE1234F","status":"VALID","aadhaar_seeding_status":"y","name_as_per_pan_match":true}`))
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	body, err := svc.VerifyIdentity(context.Background(), "ABCDE1234F", "PAN", "John Doe", "01/01/1990")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if result["aadhaar_seeding_status"] != "y" {
		t.Fatalf("expected fields outside the old curated set to pass through, got: %v", result)
	}
	if result["name_as_per_pan_match"] != true {
		t.Fatalf("expected name_as_per_pan_match to pass through, got: %v", result)
	}
}

func TestIdentityServiceResolvesGST(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error_message":"","corporate_name":"Example Corp","gstin":"29AABCU9603R1ZM","details":{}}`))
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	body, err := svc.VerifyIdentity(context.Background(), "29AABCU9603R1ZM", "GST", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if result["gstin"] != "29AABCU9603R1ZM" {
		t.Fatalf("unexpected result: %v", result)
	}
}

func TestIdentityServiceDigioRejectionPassesThrough(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"BAD_REQUEST","message":"Invalid Pan Number Detected"}`))
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	body, err := svc.VerifyIdentity(context.Background(), "ABCDE1234F", "PAN", "John Doe", "01/01/1990")
	if err != nil {
		t.Fatalf("expected Digio's rejection to pass through without a Go error, got: %v", err)
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if result["code"] != "BAD_REQUEST" {
		t.Fatalf("expected Digio's raw rejection body, got: %v", result)
	}
}

func TestIdentityServiceNonObjectErrorBodyStillErrors(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`<html>not json</html>`))
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	if _, err := svc.VerifyIdentity(context.Background(), "ABCDE1234F", "PAN", "John Doe", "01/01/1990"); err == nil {
		t.Fatal("expected an error when Digio's response body isn't valid JSON")
	}
}

func TestIdentityServiceInvalidPANFormat(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("Digio should never be called for an invalid PAN format")
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	_, err := svc.VerifyIdentity(context.Background(), "INVALID", "PAN", "John Doe", "01/01/1990")
	if !errors.Is(err, credential.ErrInvalidCredID) {
		t.Fatalf("expected ErrInvalidCredID, got %v", err)
	}
}

func TestIdentityServiceUnsupportedType(t *testing.T) {
	t.Parallel()

	registry, closeServer := newTestRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("Digio should never be called for an unsupported credential type")
	})
	defer closeServer()

	svc := service.NewIdentityService(registry)

	_, err := svc.VerifyIdentity(context.Background(), "123", "UNKNOWN", "", "")
	if !errors.Is(err, credential.ErrUnsupportedCredType) {
		t.Fatalf("expected ErrUnsupportedCredType, got %v", err)
	}
}
