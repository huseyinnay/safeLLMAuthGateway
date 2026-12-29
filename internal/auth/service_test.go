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

func (m *memStore) DeleteUser(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	delete(m.byName, u.Username)
	delete(m.users, userID)
	for k, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, k)
		}
	}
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
	mu         sync.Mutex
	lastUserID string
	blockCh    chan struct{}
}

func (c *stubChatClient) Health(context.Context) error { return nil }
func (c *stubChatClient) Chat(ctx context.Context, req clients.ChatRequest) (*clients.ChatResponse, error) {
	c.mu.Lock()
	c.lastUserID = req.UserID
	ch := c.blockCh
	c.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &clients.ChatResponse{
		SessionID: "sess-1",
		UserID:    req.UserID,
		Answer:    "ok",
	}, nil
}
func (c *stubChatClient) ChatStream(ctx context.Context, req clients.ChatRequest, onChunk func([]byte) error) error {
	c.mu.Lock()
	c.lastUserID = req.UserID
	ch := c.blockCh
	c.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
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

	// Admin cannot delete their own account
	if _, err := svc.AdminDeleteUser(ctx, adminUser, adminUser.ID); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected self-delete to fail with ErrInvalidInput, got %v", err)
	}

	// Full KVKK cascading user deletion wipes chat + memory + auth_db and logs audit
	delRes, err := svc.AdminDeleteUser(ctx, adminUser, ali.ID)
	if err != nil {
		t.Fatalf("AdminDeleteUser failed: %v", err)
	}
	if delRes.SessionsDeleted != 1 || delRes.MemoriesDeleted != 1 {
		t.Fatalf("unexpected cascading delete counts: %+v", delRes)
	}
	if _, _, err := svc.Login(ctx, "ali", "AliPass123!"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected deleted user login to fail, got %v", err)
	}
}

func TestMaxThreeConcurrentChatsPerUser(t *testing.T) {
	ctx := context.Background()
	st := newMemStore()
	block := make(chan struct{})
	chatCli := &stubChatClient{blockCh: block}
	memCli := &stubMemClient{}

	svc, err := NewService(Config{
		Store:                     st,
		ChatClient:                chatCli,
		MemoryClient:              memCli,
		PasswordIters:             1000,
		AllowSelfRegister:         true,
		MaxConcurrentChatsPerUser: 3,
	})
	if err != nil {
		t.Fatal(err)
	}

	ali, _, err := svc.Register(ctx, "ali_conc", "Ali", "AliPass123!")
	if err != nil {
		t.Fatal(err)
	}
	veli, _, err := svc.Register(ctx, "veli_conc", "Veli", "VeliPass123!")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	// Launch 3 simultaneous streaming/chat requests for Ali
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = svc.ChatStream(ctx, ali, UserChatInput{Message: "Soru"}, nil)
		}()
	}

	// Wait briefly until all 3 slots are acquired
	deadline := time.Now().Add(2 * time.Second)
	for {
		svc.chatMu.Lock()
		n := svc.activeChats[ali.ID]
		svc.chatMu.Unlock()
		if n == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for 3 active chats")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 4th concurrent request by Ali MUST fail with ErrTooManyRequests
	if _, err := svc.Chat(ctx, ali, UserChatInput{Message: "4. Soru"}); !errors.Is(err, ErrTooManyRequests) {
		t.Fatalf("expected 4th concurrent chat to fail with ErrTooManyRequests, got %v", err)
	}
	if err := svc.ChatStream(ctx, ali, UserChatInput{Message: "4. Stream"}, nil); !errors.Is(err, ErrTooManyRequests) {
		t.Fatalf("expected 4th concurrent stream to fail with ErrTooManyRequests, got %v", err)
	}

	// Veli is NOT affected by Ali hitting Ali's 3-request limit!
	veliCtx, cancel := context.WithCancel(ctx)
	veliEntered := make(chan error, 1)
	go func() {
		veliEntered <- svc.ChatStream(veliCtx, veli, UserChatInput{Message: "Veli sorusu"}, nil)
	}()
	time.Sleep(20 * time.Millisecond)
	svc.chatMu.Lock()
	veliActive := svc.activeChats[veli.ID]
	svc.chatMu.Unlock()
	if veliActive != 1 {
		t.Fatalf("expected Veli to acquire slot independently, got active=%d", veliActive)
	}
	cancel()
	<-veliEntered

	// Release the 3 blocked requests for Ali -> Ali can immediately ask again!
	close(block)
	wg.Wait()

	chatCli.mu.Lock()
	chatCli.blockCh = nil
	chatCli.mu.Unlock()

	if _, err := svc.Chat(ctx, ali, UserChatInput{Message: "Slot açıldı"}); err != nil {
		t.Fatalf("expected Ali to succeed after slots released, got %v", err)
	}
}
