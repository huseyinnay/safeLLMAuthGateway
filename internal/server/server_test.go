package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"safellm-gateway/internal/auth"
	"safellm-gateway/internal/clients"
	"safellm-gateway/internal/netguard"
	"safellm-gateway/internal/store"
)

type fakeStore struct {
	mu       sync.Mutex
	users    map[string]store.User
	byName   map[string]string
	sessions map[string]store.AuthSession
	audits   []store.AuditLog
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:    make(map[string]store.User),
		byName:   make(map[string]string),
		sessions: make(map[string]store.AuthSession),
	}
}

func (f *fakeStore) CreateUser(_ context.Context, u store.User) (*store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.byName[u.Username]; ok {
		return nil, store.ErrConflict
	}
	u.CreatedAt = time.Now().UTC()
	u.UpdatedAt = u.CreatedAt
	f.users[u.ID] = u
	f.byName[u.Username] = u.ID
	cp := u
	return &cp, nil
}
func (f *fakeStore) GetUserByUsername(_ context.Context, username string) (*store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.byName[username]
	if !ok {
		return nil, store.ErrNotFound
	}
	u := f.users[id]
	return &u, nil
}
func (f *fakeStore) GetUserByID(_ context.Context, id string) (*store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &u, nil
}
func (f *fakeStore) ListUsers(_ context.Context, _ int) ([]store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.User, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	return out, nil
}
func (f *fakeStore) CountAdmins(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, u := range f.users {
		if u.Role == store.RoleAdmin && u.IsActive {
			n++
		}
	}
	return n, nil
}
func (f *fakeStore) UpdateUserRole(_ context.Context, id, role string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return store.ErrNotFound
	}
	u.Role = role
	f.users[id] = u
	return nil
}
func (f *fakeStore) UpdateUserActive(_ context.Context, id string, active bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return store.ErrNotFound
	}
	u.IsActive = active
	f.users[id] = u
	return nil
}
func (f *fakeStore) DeleteUser(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return store.ErrNotFound
	}
	delete(f.byName, u.Username)
	delete(f.users, id)
	for k, s := range f.sessions {
		if s.UserID == id {
			delete(f.sessions, k)
		}
	}
	return nil
}
func (f *fakeStore) CreateSession(_ context.Context, s store.AuthSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[s.TokenHash] = s
	return nil
}
func (f *fakeStore) GetSessionWithUser(_ context.Context, tokenHash string) (*store.AuthSession, *store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[tokenHash]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	u := f.users[s.UserID]
	return &s, &u, nil
}
func (f *fakeStore) TouchSession(context.Context, string) error { return nil }
func (f *fakeStore) DeleteSessionByTokenHash(_ context.Context, th string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, th)
	return nil
}
func (f *fakeStore) DeleteUserSessions(_ context.Context, uid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, s := range f.sessions {
		if s.UserID == uid {
			delete(f.sessions, k)
		}
	}
	return nil
}
func (f *fakeStore) DeleteExpiredSessions(context.Context) error { return nil }
func (f *fakeStore) AppendAuditLog(_ context.Context, adminID, targetID, action, resID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, store.AuditLog{
		ID:           int64(len(f.audits) + 1),
		AdminUserID:  adminID,
		TargetUserID: targetID,
		Action:       action,
		ResourceID:   resID,
	})
	return nil
}
func (f *fakeStore) ListAuditLogs(_ context.Context, _ int) ([]store.AuditLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.AuditLog(nil), f.audits...), nil
}
func (f *fakeStore) Ping(context.Context) error { return nil }
func (f *fakeStore) Close()                     {}

type fakeChat struct{}

func (fakeChat) Health(context.Context) error { return nil }
func (fakeChat) Chat(_ context.Context, r clients.ChatRequest) (*clients.ChatResponse, error) {
	return &clients.ChatResponse{SessionID: "s1", UserID: r.UserID, Answer: "merhaba"}, nil
}
func (fakeChat) ChatStream(_ context.Context, _ clients.ChatRequest, onChunk func([]byte) error) error {
	if onChunk != nil {
		_ = onChunk([]byte("event: meta\ndata: {\"type\":\"meta\",\"session_id\":\"s1\"}\n\n"))
		_ = onChunk([]byte("event: delta\ndata: {\"type\":\"delta\",\"delta\":\"merhaba\"}\n\n"))
	}
	return nil
}
func (fakeChat) ListSessions(_ context.Context, uid string, _ int) ([]clients.ChatSession, error) {
	return []clients.ChatSession{{ID: "s1", UserID: uid, Title: "Test"}}, nil
}
func (fakeChat) ListSessionMessages(_ context.Context, uid, sid string, _ int) ([]clients.ChatMessage, error) {
	return []clients.ChatMessage{{ID: 1, SessionID: sid, UserID: uid, Role: "user", Content: "hi"}}, nil
}
func (fakeChat) DeleteSession(context.Context, string, string) (int64, error) { return 1, nil }
func (fakeChat) DeleteUserSessions(context.Context, string) (int64, error)    { return 1, nil }

type fakeMem struct{}

func (fakeMem) Health(context.Context) error { return nil }
func (fakeMem) ListMemories(_ context.Context, uid string, _ int) ([]clients.MemoryItem, error) {
	return []clients.MemoryItem{{ID: 1, UserID: uid, Category: "profile", Fact: "Ali"}}, nil
}
func (fakeMem) DeleteMemory(context.Context, string, int64) (int64, error) { return 1, nil }
func (fakeMem) DeleteUserMemories(context.Context, string) (int64, error)  { return 1, nil }

func TestGatewayHTTPAuthAndRBAC(t *testing.T) {
	st := newFakeStore()
	svc, err := auth.NewService(auth.Config{
		Store:             st,
		ChatClient:        fakeChat{},
		MemoryClient:      fakeMem{},
		SessionTTL:        time.Hour,
		PasswordIters:     1000,
		AllowSelfRegister: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnsureBootstrapAdmin(context.Background(), "admin", "AdminPass123!"); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Config{
		Endpoint:            &netguard.EndpointSpec{Network: "tcp", Address: "127.0.0.1:8080"},
		Service:             svc,
		AllowedOrigins:      []string{"http://localhost:5173"},
		AuthRateLimitMax:    3,
		AuthRateLimitWindow: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unauthenticated /api/sessions -> 401
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sessions", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 2. Register regular user 'ali' -> 201 + HttpOnly cookie
	regReq := httptest.NewRequest(http.MethodPost, "/api/auth/register",
		bytes.NewBufferString(`{"username":"ali","display_name":"Ali","password":"AliPassword123!"}`))
	regReq.Header.Set("Origin", "http://localhost:5173")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, regReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("missing CORS header for allowed origin")
	}
	var aliCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			aliCookie = c
		}
	}
	if aliCookie == nil || !aliCookie.HttpOnly {
		t.Fatal("expected HttpOnly session cookie")
	}

	var regResp struct {
		User store.User `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)

	// 3. Regular user can call /api/chat & /api/chat/stream & /api/memories
	chatReq := httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewBufferString(`{"message":"Selam"}`))
	chatReq.AddCookie(aliCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, chatReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("user /api/chat expected 200, got %d", rec.Code)
	}

	streamReq := httptest.NewRequest(http.MethodPost, "/api/chat/stream", bytes.NewBufferString(`{"message":"Selam stream"}`))
	streamReq.AddCookie(aliCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, streamReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("user /api/chat/stream expected 200 SSE, got %d ct=%s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("event: delta")) {
		t.Fatalf("expected SSE delta event in body, got %s", rec.Body.String())
	}

	// 4. Regular user blocked from /api/admin/users -> 403
	adminAttempt := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	adminAttempt.AddCookie(aliCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminAttempt)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("regular user /api/admin/users expected 403, got %d", rec.Code)
	}

	// 5. Disallowed Origin blocked on POST -> 403 (CSRF protection)
	evilReq := httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewBufferString(`{"message":"csrf"}`))
	evilReq.Header.Set("Origin", "https://evil.example")
	evilReq.AddCookie(aliCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, evilReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed origin expected 403, got %d", rec.Code)
	}

	// 6. Admin login -> view Ali's memories -> verify audit log
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"admin","password":"AdminPass123!"}`))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, loginReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login expected 200, got %d", rec.Code)
	}
	adminCookie := rec.Result().Cookies()[0]

	viewMemReq := httptest.NewRequest(http.MethodGet, "/api/admin/users/"+regResp.User.ID+"/memories", nil)
	viewMemReq.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, viewMemReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin view memories expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	auditReq := httptest.NewRequest(http.MethodGet, "/api/admin/audit-logs", nil)
	auditReq.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, auditReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin audit-logs expected 200, got %d", rec.Code)
	}
	var auditResp struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &auditResp)
	if auditResp.Count != 1 {
		t.Fatalf("expected 1 audit log entry, got %d", auditResp.Count)
	}

	// 7. Admin full KVKK user deletion: DELETE /api/admin/users/{user_id}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/admin/users/"+regResp.User.ID, nil)
	delReq.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, delReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/admin/users expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Ali's old session cookie must immediately return 401
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(aliCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, meReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted user cookie expected 401, got %d", rec.Code)
	}

	// 8. Brute-force login rate limit: 3 wrong passwords -> 401; 4th attempt -> 429 + Retry-After
	for i := 0; i < 3; i++ {
		badLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login",
			bytes.NewBufferString(`{"username":"admin","password":"WrongPassword!"}`))
		badLogin.RemoteAddr = "127.0.0.1:55111"
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, badLogin)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}
	blockedLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"admin","password":"AdminPass123!"}`))
	blockedLogin.RemoteAddr = "127.0.0.1:55111"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, blockedLogin)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 Too Many Requests with Retry-After, got %d", rec.Code)
	}
}
