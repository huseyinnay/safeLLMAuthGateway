package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"safellm-gateway/internal/security"
)

// ErrUpstreamForbidden is returned when the chat service rejects a request with 403.
var ErrUpstreamForbidden = errors.New("chatclient: forbidden")

// ErrUpstreamNotFound is returned when an upstream resource is not found (404).
var ErrUpstreamNotFound = errors.New("chatclient: not found")

// ChatRequest is forwarded to safeLLMChatMemoryDatabase POST /v1/chat.
type ChatRequest struct {
	UserID       string  `json:"user_id"`
	SessionID    string  `json:"session_id,omitempty"`
	Message      string  `json:"message"`
	HistoryLimit int     `json:"history_limit,omitempty"`
	MemoryLimit  int     `json:"memory_limit,omitempty"`
	Temperature  float64 `json:"temperature,omitempty"`
	MaxTokens    int     `json:"max_tokens,omitempty"`
}

// Usage mirrors token usage reported by safeLLMEngine.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens,omitempty"`
	CompletionTokens int `json:"completion_tokens,omitempty"`
	TotalTokens      int `json:"total_tokens,omitempty"`
}

// ChatResponse is returned by safeLLMChatMemoryDatabase POST /v1/chat.
type ChatResponse struct {
	SessionID           string `json:"session_id"`
	UserID              string `json:"user_id"`
	Answer              string `json:"answer"`
	MemoriesUsed        int    `json:"memories_used"`
	HistoryMessagesUsed int    `json:"history_messages_used"`
	Model               string `json:"model,omitempty"`
	Usage               Usage  `json:"usage,omitempty"`
}

// ChatSession represents a decrypted chat session from safeLLMChatMemoryDatabase.
type ChatSession struct {
	ID        string    `json:"session_id"`
	UserID    string    `json:"user_id"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ChatMessage represents a single decrypted chat message from safeLLMChatMemoryDatabase.
type ChatMessage struct {
	ID        int64     `json:"id"`
	SessionID string    `json:"session_id"`
	UserID    string    `json:"user_id"`
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// ChatClient abstracts Unix-socket communication with safeLLMChatMemoryDatabase.
type ChatClient interface {
	Health(ctx context.Context) error
	Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error)
	ChatStream(ctx context.Context, req ChatRequest, onChunk func([]byte) error) error
	ListSessions(ctx context.Context, userID string, limit int) ([]ChatSession, error)
	ListSessionMessages(ctx context.Context, userID, sessionID string, limit int) ([]ChatMessage, error)
	DeleteSession(ctx context.Context, userID, sessionID string) (int64, error)
	DeleteUserSessions(ctx context.Context, userID string) (int64, error)
}

// UnixChatClient connects strictly to safeLLMChatMemoryDatabase over its Unix Domain Socket.
type UnixChatClient struct {
	token      string
	httpClient *http.Client
}

// NewUnixChatClient creates a chat-service client bound exclusively to socketPath.
func NewUnixChatClient(socketPath, token string, timeout time.Duration) (*UnixChatClient, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("chatclient: socket path is required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	return &UnixChatClient{
		token:      strings.TrimSpace(token),
		httpClient: newUnixHTTPClient(socketPath, timeout),
	}, nil
}

func (c *UnixChatClient) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://chat.internal/v1/health", nil)
	if err != nil {
		return err
	}
	c.setAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("chatclient: health failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("chatclient: health returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *UnixChatClient) Chat(ctx context.Context, chatReq ChatRequest) (*ChatResponse, error) {
	payload, err := json.Marshal(chatReq)
	if err != nil {
		return nil, err
	}
	defer security.Wipe(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://chat.internal/v1/chat", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("chatclient: chat request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, ErrUpstreamForbidden
	default:
		return nil, fmt.Errorf("chatclient: chat returned HTTP %d", resp.StatusCode)
	}

	var out ChatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("chatclient: invalid chat JSON: %w", err)
	}
	return &out, nil
}

// ChatStream opens an SSE stream to safeLLMChatMemoryDatabase POST /v1/chat/stream over chat.sock
// and immediately forwards raw SSE chunks to onChunk with zero buffering delay.
func (c *UnixChatClient) ChatStream(ctx context.Context, chatReq ChatRequest, onChunk func([]byte) error) error {
	payload, err := json.Marshal(chatReq)
	if err != nil {
		return err
	}
	defer security.Wipe(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://chat.internal/v1/chat/stream", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("chatclient: chat stream request failed: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		return ErrUpstreamForbidden
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		return fmt.Errorf("chatclient: chat stream returned HTTP %d", resp.StatusCode)
	}

	buf := make([]byte, 4096)
	defer security.Wipe(buf)

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 && onChunk != nil {
			if err := onChunk(buf[:n]); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return fmt.Errorf("chatclient: stream read failed: %w", readErr)
		}
	}
}

func (c *UnixChatClient) ListSessions(ctx context.Context, userID string, limit int) ([]ChatSession, error) {
	if limit <= 0 {
		limit = 50
	}
	endpoint := fmt.Sprintf("http://chat.internal/v1/users/%s/sessions?limit=%d", url.PathEscape(userID), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("chatclient: list sessions failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("chatclient: list sessions returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Sessions []ChatSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("chatclient: invalid sessions JSON: %w", err)
	}
	if parsed.Sessions == nil {
		return []ChatSession{}, nil
	}
	return parsed.Sessions, nil
}

func (c *UnixChatClient) ListSessionMessages(ctx context.Context, userID, sessionID string, limit int) ([]ChatMessage, error) {
	if limit <= 0 {
		limit = 100
	}
	endpoint := fmt.Sprintf("http://chat.internal/v1/users/%s/sessions/%s/messages?limit=%d",
		url.PathEscape(userID), url.PathEscape(sessionID), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("chatclient: list messages failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	defer security.Wipe(body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("chatclient: list messages returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Messages []ChatMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("chatclient: invalid messages JSON: %w", err)
	}
	if parsed.Messages == nil {
		return []ChatMessage{}, nil
	}
	return parsed.Messages, nil
}

func (c *UnixChatClient) DeleteSession(ctx context.Context, userID, sessionID string) (int64, error) {
	endpoint := fmt.Sprintf("http://chat.internal/v1/users/%s/sessions/%s",
		url.PathEscape(userID), url.PathEscape(sessionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return 0, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("chatclient: delete session failed: %w", err)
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
		return 0, fmt.Errorf("chatclient: delete session returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.Deleted, nil
}

func (c *UnixChatClient) DeleteUserSessions(ctx context.Context, userID string) (int64, error) {
	endpoint := fmt.Sprintf("http://chat.internal/v1/users/%s/sessions", url.PathEscape(userID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return 0, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("chatclient: delete user sessions failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("chatclient: delete user sessions returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.Deleted, nil
}

func (c *UnixChatClient) setAuth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

func newUnixHTTPClient(socketPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}
