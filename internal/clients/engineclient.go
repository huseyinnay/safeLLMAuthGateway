package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"safellm-gateway/internal/security"
)

// ErrSwitchConflict is returned when a model switch is already in progress.
var ErrSwitchConflict = errors.New("engineclient: model switch already in progress")

// ModelInfo describes a local GGUF model discovered by safeLLMEngine.
type ModelInfo struct {
	Filename     string `json:"filename"`
	Name         string `json:"name"`
	Architecture string `json:"architecture,omitempty"`
	SizeBytes    int64  `json:"size_bytes"`
	Active       bool   `json:"active"`
}

// ModelCatalog holds the available GGUF models and live engine state.
type ModelCatalog struct {
	EngineState string      `json:"engine_state"` // "ready", "switching", "starting", "error"
	ActiveModel string      `json:"active_model"`
	TargetModel string      `json:"target_model,omitempty"`
	VRAMMode    string      `json:"vram_mode,omitempty"`
	Error       string      `json:"error,omitempty"`
	CanSwitch   bool        `json:"can_switch"`
	Models      []ModelInfo `json:"models"`
}

// EngineClient abstracts Unix-socket communication with safeLLMEngine (api.sock).
type EngineClient interface {
	ListModels(ctx context.Context) (*ModelCatalog, error)
	SwitchModel(ctx context.Context, filename string) (*ModelCatalog, error)
}

// UnixEngineClient connects strictly to safeLLMEngine over api.sock.
type UnixEngineClient struct {
	token      string
	httpClient *http.Client
}

// NewUnixEngineClient creates a safeLLMEngine client bound exclusively to socketPath.
func NewUnixEngineClient(socketPath, token string, timeout time.Duration) (*UnixEngineClient, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("engineclient: socket path is required")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &UnixEngineClient{
		token:      strings.TrimSpace(token),
		httpClient: newUnixHTTPClient(socketPath, timeout),
	}, nil
}

func (c *UnixEngineClient) ListModels(ctx context.Context) (*ModelCatalog, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://safellm.internal/v1/models", nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("engineclient: list models failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("engineclient: list models returned HTTP %d", resp.StatusCode)
	}

	var cat ModelCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil, fmt.Errorf("engineclient: invalid models JSON: %w", err)
	}
	if cat.Models == nil {
		cat.Models = []ModelInfo{}
	}
	return &cat, nil
}

func (c *UnixEngineClient) SwitchModel(ctx context.Context, filename string) (*ModelCatalog, error) {
	payload, err := json.Marshal(map[string]string{"model": filename})
	if err != nil {
		return nil, err
	}
	defer security.Wipe(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://safellm.internal/v1/models/switch", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("engineclient: switch model failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusOK:
	case http.StatusConflict:
		return nil, ErrSwitchConflict
	default:
		return nil, fmt.Errorf("engineclient: switch model returned HTTP %d", resp.StatusCode)
	}

	var cat ModelCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil, fmt.Errorf("engineclient: invalid switch response JSON: %w", err)
	}
	return &cat, nil
}
