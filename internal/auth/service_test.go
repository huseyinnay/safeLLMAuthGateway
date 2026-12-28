package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"safellm-gateway/internal/clients"
	"safellm-gateway/internal/store"
)

type memStore struct {
	mu       sync.Mutex
	users    map[string]store.User
	byName   map[string]string
	sessions map[string]store.AuthSession
	audits   []store.AuditLog
	nextAud  int64
}

func newMemStore() *memStore {
	return &memStore{
		users:    make(map[string]store.User),
		byName:   make(map[string]string),
		sessions: make(map[string]store.AuthSession),
	}
}

func (m *memStore) CreateUser(_ context.Context, u store.User) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byName[u.Username]; exists {
		return nil, store.ErrConflict
	}
	now := time.Now().UTC()
	u.CreatedAt = now
	u.UpdatedAt = now
	m.users[u.ID] = u
	m.byName[u.Username] = u.ID
	cp := u
	return &cp, nil
}

func (m *memStore) GetUserByUsername(_ context.Context, username string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byName[username]
	if !ok {
		return nil, store.ErrNotFound
	}
	u := m.users[id]
	return &u, nil
}

func (m *memStore) GetUserByID(_ context.Context, userID string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &u, nil
}

func (m *memStore) ListUsers(_ context.Context, _ int) ([]store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return out, nil
}

func (m *memStore) CountAdmins(_ context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, u := range m.users {
		if u.Role == store.RoleAdmin && u.IsActive {
			n++
		}
	}
	return n, nil
}

func (m *memStore) UpdateUserRole(_ context.Context, userID, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.Role = role
	m.users[userID] = u
	return nil
}

func (m *memStore) UpdateUserActive(_ context.Context, userID string, isActive bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.IsActive = isActive
	m.users[userID] = u
	return nil
}

func (m *memStore) CreateSession(_ context.Context, s store.AuthSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.CreatedAt = time.Now().UTC()
	s.LastSeenAt = s.CreatedAt
	m.sessions[s.TokenHash] = s
	return nil
}

func (m *memStore) GetSessionWithUser(_ context.Context, tokenHash string) (*store.AuthSession, *store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[tokenHash]
	if !ok || time.Now().After(s.ExpiresAt) {
		return nil, nil, store.ErrNotFound
	}
	u, ok := m.users[s.UserID]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	return &s, &u, nil
}

func (m *memStore) TouchSession(_ context.Context, _ string) error { return nil }

func (m *memStore) DeleteSessionByTokenHash(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, tokenHash)
	return nil
}

func (m *memStore) DeleteUserSessions(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, k)
		}
	}
	return nil
}

func (m *memStore) DeleteExpiredSessions(_ context.Context) error { return nil }

func (m *memStore) AppendAuditLog(_ context.Context, adminUserID, targetUserID, action, resourceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextAud++
	m.audits = append(m.audits, store.AuditLog{
		ID:           m.nextAud,
		AdminUserID:  adminUserID,
		TargetUserID: targetUserID,
		Action:       action,
		ResourceID:   resourceID,
		CreatedAt:    time.Now().UTC(),
	})
	return nil
}

func (m *memStore) ListAuditLogs(_ context.Context, _ int) ([]store.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.AuditLog, len(m.audits))
	copy(out, m.audits)
	return out, nil
}

func (m *memStore) Ping(_ context.Context) error { return nil }
func (m *memStore) Close()                       {}

type stubChatClient struct {
	lastUserID string
}

func (c *stubChatClient) Health(context.Context) error { return nil }
func (c *stubChatClient) Chat(_ context.Context, req clients.ChatRequest) (*clients.ChatResponse, error) {
	c.lastUserID = req.UserID
	return &clients.ChatResponse{
		SessionID: "sess-1",
		UserID:    req.UserID,
		Answer:    "ok",
	}, nil
}
func (c *stubChatClient) ChatStream(_ context.Context, req clients.ChatRequest, onChunk func([]byte) error) error {
	c.lastUserID = req.UserID
	if onChunk != nil {
		return onChunk([]byte("event: delta\ndata: {\"type\":\"delta\",\"delta\":\"ok\"}\n\n"))
	}
	return nil
}
func (c *stubChatClient) ListSessions(_ context.Context, userID string, _ int) ([]clients.ChatSession, error) {
	c.lastUserID = userID
	return []clients.ChatSession{{ID: "sess-1", UserID: userID, Title: "Hello"}}, nil
}
func (c *stubChatClient) ListSessionMessages(_ context.Context, userID, sessionID string, _ int) ([]clients.ChatMessage, error) {
	c.lastUserID = userID
	return []clients.ChatMessage{{ID: 1, SessionID: sessionID, UserID: userID, Role: "user", Content: "hi"}}, nil
}
func (c *stubChatClient) DeleteSession(_ context.Context, userID, _ string) (int64, error) {
	c.lastUserID = userID
	return 1, nil
}
func (c *stubChatClient) DeleteUserSessions(_ context.Context, userID string) (int64, error) {
	c.lastUserID = userID
	return 1, nil
}

type stubMemClient struct {
	lastUserID string
}

func (m *stubMemClient) Health(context.Context) error { return nil }
func (m *stubMemClient) ListMemories(_ context.Context, userID string, _ int) ([]clients.MemoryItem, error) {
	m.lastUserID = userID
	return []clients.MemoryItem{{ID: 10, UserID: userID, Category: "profile", Fact: "Go developer"}}, nil
}
func (m *stubMemClient) DeleteMemory(_ context.Context, userID string, _ int64) (int64, error) {
	m.lastUserID = userID
	return 1, nil
}
func (m *stubMemClient) DeleteUserMemories(_ context.Context, userID string) (int64, error) {
	m.lastUserID = userID
	return 1, nil
}

func TestAuthRBACAndAuditLogs(t *testing.T) {
	ctx := context.Background()
	st := newMemStore()
	chatCli := &stubChatClient{}
	memCli := &stubMemClient{}

	svc, err := NewService(Config{
		Store:             st,
		ChatClient:        chatCli,
		MemoryClient:      memCli,
		SessionTTL:        time.Hour,
		PasswordIters:     1000,
		AllowSelfRegister: true,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	// Bootstrap admin
	created, err := svc.EnsureBootstrapAdmin(ctx, "admin", "AdminPass123!")
	if err != nil || !created {
		t.Fatalf("EnsureBootstrapAdmin failed: created=%v err=%v", created, err)
	}
	adminUser, _, err := svc.Login(ctx, "admin", "AdminPass123!")
	if err != nil || adminUser.Role != store.RoleAdmin {
		t.Fatalf("admin login failed: %v", err)
	}

	// Register regular user
	ali, aliToken, err := svc.Register(ctx, "ali", "Ali", "AliPass123!")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if ali.Role != store.RoleUser {
		t.Fatalf("expected user role, got %s", ali.Role)
	}

	// Authenticate session
	authed, err := svc.Authenticate(ctx, aliToken)
	if err != nil || authed.ID != ali.ID {
		t.Fatalf("Authenticate failed: %v", err)
	}

	// Regular user cannot call admin operations
	if _, err := svc.AdminListUsers(ctx, ali, 10); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for regular user, got %v", err)
	}
	if _, err := svc.AdminListUserMemories(ctx, ali, adminUser.ID, 10); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for regular user viewing memories, got %v", err)
	}

	// Regular user chat always passes actor.ID
	if _, err := svc.Chat(ctx, ali, UserChatInput{Message: "Merhaba"}); err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if chatCli.lastUserID != ali.ID {
		t.Fatalf("expected chat forwarded with %s, got %s", ali.ID, chatCli.lastUserID)
	}

	// Admin can view Ali's sessions & memories and audit logs are recorded
	if _, err := svc.AdminListUserSessions(ctx, adminUser, ali.ID, 10); err != nil {
		t.Fatalf("AdminListUserSessions failed: %v", err)
	}
	if _, err := svc.AdminListUserMemories(ctx, adminUser, ali.ID, 10); err != nil {
		t.Fatalf("AdminListUserMemories failed: %v", err)
	}
	logs, err := svc.AdminListAuditLogs(ctx, adminUser, 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("expected 2 audit logs, got %d (err=%v)", len(logs), err)
	}

	// Cannot demote the last active admin
	if err := svc.AdminUpdateUserRole(ctx, adminUser, adminUser.ID, store.RoleUser); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error demoting last admin, got %v", err)
	}

	// Deactivating Ali revokes Ali's active session immediately
	if err := svc.AdminUpdateUserActive(ctx, adminUser, ali.ID, false); err != nil {
		t.Fatalf("AdminUpdateUserActive failed: %v", err)
	}
	if _, err := svc.Authenticate(ctx, aliToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected Ali's session to be revoked, got %v", err)
	}
}
