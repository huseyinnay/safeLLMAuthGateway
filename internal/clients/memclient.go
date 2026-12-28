package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"safellm-gateway/internal/security"
)

// MemoryItem represents a decrypted persistent user fact returned by safeLLMMemoryDatabase.
type MemoryItem struct {
	ID        int64     `json:"id"`
	UserID    string    `json:"user_id"`
	Category  string    `json:"category"`
	Fact      string    `json:"fact"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// MemoryClient abstracts Unix-socket communication with safeLLMMemoryDatabase.
type MemoryClient interface {
	Health(ctx context.Context) error
	ListMemories(ctx context.Context, userID string, limit int) ([]MemoryItem, error)
	DeleteMemory(ctx context.Context, userID string, memoryID int64) (int64, error)
	DeleteUserMemories(ctx context.Context, userID string) (int64, error)
}

// UnixMemoryClient connects strictly to safeLLMMemoryDatabase over its Unix Domain Socket.
type UnixMemoryClient struct {
	token      string
	httpClient *http.Client
}

// NewUnixMemoryClient creates a memory-service client bound exclusively to socketPath.
func NewUnixMemoryClient(socketPath, token string, timeout time.Duration) (*UnixMemoryClient, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("memclient: socket path is required")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &UnixMemoryClient{
		token:      strings.TrimSpace(token),
		httpClient: newUnixHTTPClient(socketPath, timeout),
	}, nil
}

func (c *UnixMemoryClient) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://memory.internal/v1/health", nil)
	if err != nil {
		return err
	}
	c.setAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("memclient: health failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("memclient: health returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *UnixMemoryClient) ListMemories(ctx context.Context, userID string, limit int) ([]MemoryItem, error) {
	if limit <= 0 {
		limit = 100
	}
	endpoint := fmt.Sprintf("http://memory.internal/v1/users/%s/memories?limit=%d", url.PathEscape(userID), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("memclient: list memories failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("memclient: list memories returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Memories []MemoryItem `json:"memories"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("memclient: invalid memories JSON: %w", err)
	}
	if parsed.Memories == nil {
		return []MemoryItem{}, nil
	}
	return parsed.Memories, nil
}

func (c *UnixMemoryClient) DeleteMemory(ctx context.Context, userID string, memoryID int64) (int64, error) {
	endpoint := fmt.Sprintf("http://memory.internal/v1/users/%s/memories/%s",
		url.PathEscape(userID), strconv.FormatInt(memoryID, 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return 0, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("memclient: delete memory failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return 0, ErrUpstreamNotFound
	default:
		return 0, fmt.Errorf("memclient: delete memory returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.Deleted, nil
}

func (c *UnixMemoryClient) DeleteUserMemories(ctx context.Context, userID string) (int64, error) {
	endpoint := fmt.Sprintf("http://memory.internal/v1/users/%s/memories", url.PathEscape(userID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return 0, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("memclient: delete user memories failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("memclient: delete user memories returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.Deleted, nil
}

func (c *UnixMemoryClient) setAuth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}
