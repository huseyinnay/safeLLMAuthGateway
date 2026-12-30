package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"safellm-gateway/internal/clients"
	"safellm-gateway/internal/security"
	"safellm-gateway/internal/store"
)

var (
	ErrInvalidInput      = errors.New("invalid input")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrNotFound          = errors.New("not found")
	ErrConflict          = errors.New("conflict")
	ErrAccountDisabled   = errors.New("account disabled")
	ErrRegisterDisabled  = errors.New("self-registration is disabled")
	ErrTooManyRequests   = errors.New("too many concurrent chat requests")
)

const DefaultMaxConcurrentChatsPerUser = 3

// Config configures the Auth + RBAC + BFF Gateway Service.
type Config struct {
	Store                     store.Store
	ChatClient                clients.ChatClient
	MemoryClient              clients.MemoryClient
	EngineClient              clients.EngineClient
	SessionTTL                time.Duration
	PasswordIters             int
	AllowSelfRegister         bool
	MaxConcurrentChatsPerUser int
}

// Service enforces authentication, per-user isolation, RBAC (user/admin),
// admin audit logging, and proxies requests to internal Unix-socket services.
type Service struct {
	store             store.Store
	chat              clients.ChatClient
	mem               clients.MemoryClient
	engine            clients.EngineClient
	sessionTTL        time.Duration
	passwordIters     int
	allowSelfRegister bool

	maxUserChats int
	chatMu       sync.Mutex
	activeChats  map[string]int
}

// NewService constructs a validated Auth + BFF Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("auth: store is required")
	}
	if cfg.ChatClient == nil {
		return nil, errors.New("auth: chat client is required")
	}
	if cfg.MemoryClient == nil {
		return nil, errors.New("auth: memory client is required")
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	if cfg.PasswordIters <= 0 {
		cfg.PasswordIters = security.DefaultPBKDF2Iterations
	}
	if cfg.MaxConcurrentChatsPerUser <= 0 {
		cfg.MaxConcurrentChatsPerUser = DefaultMaxConcurrentChatsPerUser
	}
	return &Service{
		store:             cfg.Store,
		chat:              cfg.ChatClient,
		mem:               cfg.MemoryClient,
		engine:            cfg.EngineClient,
		sessionTTL:        cfg.SessionTTL,
		passwordIters:     cfg.PasswordIters,
		allowSelfRegister: cfg.AllowSelfRegister,
		maxUserChats:      cfg.MaxConcurrentChatsPerUser,
		activeChats:       make(map[string]int),
	}, nil
}

// SessionTTL returns the configured session duration.
func (s *Service) SessionTTL() time.Duration { return s.sessionTTL }

// ValidateUsername enforces strict lowercase/alphanumeric/handle usernames (3..64 chars).
func ValidateUsername(u string) error {
	if len(u) < 3 || len(u) > 64 {
		return fmt.Errorf("%w: username must be 3..64 characters", ErrInvalidInput)
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '@'
		if !ok {
			return fmt.Errorf("%w: username contains disallowed character", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateID validates UUIDs / session IDs before forwarding to backend services.
func ValidateID(field, id string) error {
	if len(id) < 1 || len(id) > 128 {
		return fmt.Errorf("%w: %s must be 1..128 characters", ErrInvalidInput, field)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '@'
		if !ok {
			return fmt.Errorf("%w: %s contains disallowed character", ErrInvalidInput, field)
		}
	}
	return nil
}

// EnsureBootstrapAdmin creates an initial admin user if no active admin exists yet.
func (s *Service) EnsureBootstrapAdmin(ctx context.Context, username, password string) (bool, error) {
	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}
	username = normalizeUsername(username)
	if err := ValidateUsername(username); err != nil {
		return false, err
	}
	hash, err := security.HashPassword(password, s.passwordIters)
	if err != nil {
		return false, err
	}
	id, err := security.NewUUIDv4()
	if err != nil {
		return false, err
	}
	_, err = s.store.CreateUser(ctx, store.User{
		ID:           id,
		Username:     username,
		DisplayName:  "System Administrator",
		PasswordHash: hash,
		Role:         store.RoleAdmin,
		IsActive:     true,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Register creates a new standard 'user' account and immediately issues a session.
func (s *Service) Register(ctx context.Context, username, displayName, password string) (*store.User, string, error) {
	if !s.allowSelfRegister {
		return nil, "", ErrRegisterDisabled
	}
	user, err := s.createUserInternal(ctx, username, displayName, password, store.RoleUser)
	if err != nil {
		return nil, "", err
	}
	rawToken, err := s.issueSession(ctx, user.ID)
	if err != nil {
		return nil, "", err
	}
	return user, rawToken, nil
}

// Login verifies credentials and issues a new opaque server-side session token.
func (s *Service) Login(ctx context.Context, username, password string) (*store.User, string, error) {
	username = normalizeUsername(username)
	if username == "" || password == "" {
		return nil, "", fmt.Errorf("%w: username and password are required", ErrInvalidInput)
	}

	u, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, "", ErrUnauthorized
		}
		return nil, "", err
	}
	if !security.VerifyPassword(password, u.PasswordHash) {
		return nil, "", ErrUnauthorized
	}
	if !u.IsActive {
		return nil, "", ErrAccountDisabled
	}

	rawToken, err := s.issueSession(ctx, u.ID)
	if err != nil {
		return nil, "", err
	}
	return u, rawToken, nil
}

// Authenticate validates a raw session cookie token and returns the active user.
func (s *Service) Authenticate(ctx context.Context, rawToken string) (*store.User, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, ErrUnauthorized
	}
	tokenHash := security.HashSessionToken(rawToken)
	sess, user, err := s.store.GetSessionWithUser(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, err
	}
	if !user.IsActive {
		_ = s.store.DeleteSessionByTokenHash(ctx, tokenHash)
		return nil, ErrAccountDisabled
	}
	if time.Since(sess.LastSeenAt) > 5*time.Minute {
		_ = s.store.TouchSession(ctx, sess.ID)
	}
	return user, nil
}

// Logout revokes the current session token.
func (s *Service) Logout(ctx context.Context, rawToken string) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil
	}
	return s.store.DeleteSessionByTokenHash(ctx, security.HashSessionToken(rawToken))
}

// --- User-Scoped BFF Operations (user_id is ALWAYS derived from authenticated actor) ---

// UserChatInput is the client-facing payload for POST /api/chat (no user_id field!).
type UserChatInput struct {
	SessionID    string  `json:"session_id,omitempty"`
	Message      string  `json:"message"`
	HistoryLimit int     `json:"history_limit,omitempty"`
	MemoryLimit  int     `json:"memory_limit,omitempty"`
	Temperature  float64 `json:"temperature,omitempty"`
	MaxTokens    int     `json:"max_tokens,omitempty"`
}

func (s *Service) acquireUserChatSlot(userID string) (func(), error) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()

	cur := s.activeChats[userID]
	if cur >= s.maxUserChats {
		return nil, fmt.Errorf("%w: maximum %d concurrent questions allowed per user", ErrTooManyRequests, s.maxUserChats)
	}
	s.activeChats[userID] = cur + 1

	var once sync.Once
	release := func() {
		once.Do(func() {
			s.chatMu.Lock()
			defer s.chatMu.Unlock()
			rem := s.activeChats[userID] - 1
			if rem <= 0 {
				delete(s.activeChats, userID)
			} else {
				s.activeChats[userID] = rem
			}
		})
	}
	return release, nil
}

func (s *Service) Chat(ctx context.Context, actor *store.User, in UserChatInput) (*clients.ChatResponse, error) {
	if actor == nil {
		return nil, ErrUnauthorized
	}
	msg := strings.TrimSpace(in.Message)
	if msg == "" {
		return nil, fmt.Errorf("%w: message is required", ErrInvalidInput)
	}
	if in.SessionID != "" {
		if err := ValidateID("session_id", in.SessionID); err != nil {
			return nil, err
		}
	}
	release, err := s.acquireUserChatSlot(actor.ID)
	if err != nil {
		return nil, err
	}
	defer release()

	resp, err := s.chat.Chat(ctx, clients.ChatRequest{
		UserID:       actor.ID, // Strictly from authenticated session!
		SessionID:    in.SessionID,
		Message:      msg,
		HistoryLimit: in.HistoryLimit,
		MemoryLimit:  in.MemoryLimit,
		Temperature:  in.Temperature,
		MaxTokens:    in.MaxTokens,
	})
	if err != nil {
		if errors.Is(err, clients.ErrUpstreamForbidden) {
			return nil, ErrForbidden
		}
		return nil, err
	}
	return resp, nil
}

// ChatStream streams an SSE chat completion turn strictly scoped to the authenticated actor.ID.
func (s *Service) ChatStream(ctx context.Context, actor *store.User, in UserChatInput, onChunk func([]byte) error) error {
	if actor == nil {
		return ErrUnauthorized
	}
	msg := strings.TrimSpace(in.Message)
	if msg == "" {
		return fmt.Errorf("%w: message is required", ErrInvalidInput)
	}
	if in.SessionID != "" {
		if err := ValidateID("session_id", in.SessionID); err != nil {
			return err
		}
	}
	release, err := s.acquireUserChatSlot(actor.ID)
	if err != nil {
		return err
	}
	defer release()

	err = s.chat.ChatStream(ctx, clients.ChatRequest{
		UserID:       actor.ID, // Strictly from authenticated session!
		SessionID:    in.SessionID,
		Message:      msg,
		HistoryLimit: in.HistoryLimit,
		MemoryLimit:  in.MemoryLimit,
		Temperature:  in.Temperature,
		MaxTokens:    in.MaxTokens,
	}, onChunk)
	if err != nil {
		if errors.Is(err, clients.ErrUpstreamForbidden) {
			return ErrForbidden
		}
		return err
	}
	return nil
}

func (s *Service) ListMySessions(ctx context.Context, actor *store.User, limit int) ([]clients.ChatSession, error) {
	if actor == nil {
		return nil, ErrUnauthorized
	}
	return s.chat.ListSessions(ctx, actor.ID, limit)
}

func (s *Service) ListMySessionMessages(ctx context.Context, actor *store.User, sessionID string, limit int) ([]clients.ChatMessage, error) {
	if actor == nil {
		return nil, ErrUnauthorized
	}
	if err := ValidateID("session_id", sessionID); err != nil {
		return nil, err
	}
	return s.chat.ListSessionMessages(ctx, actor.ID, sessionID, limit)
}

func (s *Service) DeleteMySession(ctx context.Context, actor *store.User, sessionID string) (int64, error) {
	if actor == nil {
		return 0, ErrUnauthorized
	}
	if err := ValidateID("session_id", sessionID); err != nil {
		return 0, err
	}
	n, err := s.chat.DeleteSession(ctx, actor.ID, sessionID)
	if errors.Is(err, clients.ErrUpstreamNotFound) {
		return 0, ErrNotFound
	}
	return n, err
}

func (s *Service) DeleteAllMySessions(ctx context.Context, actor *store.User) (int64, error) {
	if actor == nil {
		return 0, ErrUnauthorized
	}
	return s.chat.DeleteUserSessions(ctx, actor.ID)
}

func (s *Service) ListMyMemories(ctx context.Context, actor *store.User, limit int) ([]clients.MemoryItem, error) {
	if actor == nil {
		return nil, ErrUnauthorized
	}
	return s.mem.ListMemories(ctx, actor.ID, limit)
}

func (s *Service) DeleteMyMemory(ctx context.Context, actor *store.User, memoryID int64) (int64, error) {
	if actor == nil {
		return 0, ErrUnauthorized
	}
	if memoryID <= 0 {
		return 0, fmt.Errorf("%w: memory_id must be positive", ErrInvalidInput)
	}
	n, err := s.mem.DeleteMemory(ctx, actor.ID, memoryID)
	if errors.Is(err, clients.ErrUpstreamNotFound) {
		return 0, ErrNotFound
	}
	return n, err
}

func (s *Service) DeleteAllMyMemories(ctx context.Context, actor *store.User) (int64, error) {
	if actor == nil {
		return 0, ErrUnauthorized
	}
	return s.mem.DeleteUserMemories(ctx, actor.ID)
}

// ListModels returns the local GGUF model catalog and active engine state for any authenticated user.
func (s *Service) ListModels(ctx context.Context, actor *store.User) (*clients.ModelCatalog, error) {
	if actor == nil {
		return nil, ErrUnauthorized
	}
	if s.engine == nil {
		return &clients.ModelCatalog{
			EngineState: "ready",
			CanSwitch:   false,
			Models:      []clients.ModelInfo{},
		}, nil
	}
	return s.engine.ListModels(ctx)
}

// AdminSwitchModel allows ONLY an admin to unload the active GGUF model and load a different verified GGUF model.
func (s *Service) AdminSwitchModel(ctx context.Context, actor *store.User, filename string) (*clients.ModelCatalog, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if s.engine == nil {
		return nil, fmt.Errorf("%w: engine control client not configured", ErrInvalidInput)
	}
	filename = strings.TrimSpace(filename)
	if filename == "" || strings.Contains(filename, "/") || strings.Contains(filename, "\\") || strings.Contains(filename, "..") || !strings.HasSuffix(strings.ToLower(filename), ".gguf") {
		return nil, fmt.Errorf("%w: invalid GGUF filename", ErrInvalidInput)
	}

	cat, err := s.engine.SwitchModel(ctx, filename)
	if err != nil {
		if errors.Is(err, clients.ErrSwitchConflict) {
			return nil, ErrConflict
		}
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, "system", "admin_switch_model", filename)
	return cat, nil
}

// --- Admin-Only RBAC Operations (every privileged read/write emits an immutable audit log) ---

func requireAdmin(actor *store.User) error {
	if actor == nil {
		return ErrUnauthorized
	}
	if actor.Role != store.RoleAdmin {
		return ErrForbidden
	}
	return nil
}

func (s *Service) AdminListUsers(ctx context.Context, actor *store.User, limit int) ([]store.User, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	return s.store.ListUsers(ctx, limit)
}

func (s *Service) AdminCreateUser(ctx context.Context, actor *store.User, username, displayName, password, role string) (*store.User, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if role == "" {
		role = store.RoleUser
	}
	if role != store.RoleUser && role != store.RoleAdmin {
		return nil, fmt.Errorf("%w: role must be 'user' or 'admin'", ErrInvalidInput)
	}
	u, err := s.createUserInternal(ctx, username, displayName, password, role)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, u.ID, "admin_create_user", role)
	return u, nil
}

func (s *Service) AdminUpdateUserRole(ctx context.Context, actor *store.User, targetUserID, newRole string) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if err := ValidateID("user_id", targetUserID); err != nil {
		return err
	}
	if newRole != store.RoleUser && newRole != store.RoleAdmin {
		return fmt.Errorf("%w: role must be 'user' or 'admin'", ErrInvalidInput)
	}
	target, err := s.store.GetUserByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	// Guard: never allow demoting the last active admin.
	if target.Role == store.RoleAdmin && newRole != store.RoleAdmin {
		admins, err := s.store.CountAdmins(ctx)
		if err != nil {
			return err
		}
		if admins <= 1 {
			return fmt.Errorf("%w: cannot demote the last active admin", ErrInvalidInput)
		}
	}
	if err := s.store.UpdateUserRole(ctx, targetUserID, newRole); err != nil {
		return err
	}
	return s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "admin_update_role", newRole)
}

func (s *Service) AdminUpdateUserActive(ctx context.Context, actor *store.User, targetUserID string, isActive bool) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if err := ValidateID("user_id", targetUserID); err != nil {
		return err
	}
	if actor.ID == targetUserID && !isActive {
		return fmt.Errorf("%w: admin cannot deactivate their own account", ErrInvalidInput)
	}
	if err := s.store.UpdateUserActive(ctx, targetUserID, isActive); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if !isActive {
		_ = s.store.DeleteUserSessions(ctx, targetUserID)
	}
	statusLabel := "active"
	if !isActive {
		statusLabel = "disabled"
	}
	return s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "admin_update_status", statusLabel)
}

// DeleteUserResult summarizes full KVKK/GDPR cascading user erasure across all 3 data stores.
type DeleteUserResult struct {
	UserID          string `json:"user_id"`
	SessionsDeleted int64  `json:"chat_sessions_deleted"`
	MemoriesDeleted int64  `json:"memories_deleted"`
}

// AdminDeleteUser performs full cascading KVKK/GDPR erasure for targetUserID:
// 1. Disables account & revokes active auth_sessions immediately so no new writes can occur.
// 2. Wipes all encrypted chat sessions & messages via chat.sock.
// 3. Wipes all encrypted persistent memories via memory.sock.
// 4. Permanently removes the user record from auth_db and records an immutable UUID audit log.
func (s *Service) AdminDeleteUser(ctx context.Context, actor *store.User, targetUserID string) (*DeleteUserResult, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if err := ValidateID("user_id", targetUserID); err != nil {
		return nil, err
	}
	if actor.ID == targetUserID {
		return nil, fmt.Errorf("%w: admin cannot delete their own account", ErrInvalidInput)
	}

	target, err := s.store.GetUserByID(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if target.Role == store.RoleAdmin && target.IsActive {
		admins, err := s.store.CountAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if admins <= 1 {
			return nil, fmt.Errorf("%w: cannot delete the last active admin", ErrInvalidInput)
		}
	}

	// Lock out the account and revoke active cookies before cascading backend wipes.
	_ = s.store.UpdateUserActive(ctx, targetUserID, false)
	_ = s.store.DeleteUserSessions(ctx, targetUserID)

	deletedChats, err := s.chat.DeleteUserSessions(ctx, targetUserID)
	if err != nil {
		return nil, fmt.Errorf("auth: failed wiping user chat history: %w", err)
	}

	deletedMems, err := s.mem.DeleteUserMemories(ctx, targetUserID)
	if err != nil {
		return nil, fmt.Errorf("auth: failed wiping user memories: %w", err)
	}

	if err := s.store.DeleteUser(ctx, targetUserID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	_ = s.store.AppendAuditLog(
		ctx,
		actor.ID,
		targetUserID,
		"admin_delete_user",
		fmt.Sprintf("chats=%d,memories=%d", deletedChats, deletedMems),
	)

	return &DeleteUserResult{
		UserID:          targetUserID,
		SessionsDeleted: deletedChats,
		MemoriesDeleted: deletedMems,
	}, nil
}

func (s *Service) AdminListUserSessions(ctx context.Context, actor *store.User, targetUserID string, limit int) ([]clients.ChatSession, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if err := s.ensureTargetUserExists(ctx, targetUserID); err != nil {
		return nil, err
	}
	sessions, err := s.chat.ListSessions(ctx, targetUserID, limit)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "view_user_sessions", "")
	return sessions, nil
}

func (s *Service) AdminListUserSessionMessages(ctx context.Context, actor *store.User, targetUserID, sessionID string, limit int) ([]clients.ChatMessage, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if err := s.ensureTargetUserExists(ctx, targetUserID); err != nil {
		return nil, err
	}
	if err := ValidateID("session_id", sessionID); err != nil {
		return nil, err
	}
	msgs, err := s.chat.ListSessionMessages(ctx, targetUserID, sessionID, limit)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "view_user_messages", sessionID)
	return msgs, nil
}

func (s *Service) AdminDeleteUserSession(ctx context.Context, actor *store.User, targetUserID, sessionID string) (int64, error) {
	if err := requireAdmin(actor); err != nil {
		return 0, err
	}
	if err := s.ensureTargetUserExists(ctx, targetUserID); err != nil {
		return 0, err
	}
	if err := ValidateID("session_id", sessionID); err != nil {
		return 0, err
	}
	n, err := s.chat.DeleteSession(ctx, targetUserID, sessionID)
	if err != nil {
		if errors.Is(err, clients.ErrUpstreamNotFound) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "delete_user_session", sessionID)
	return n, nil
}

func (s *Service) AdminListUserMemories(ctx context.Context, actor *store.User, targetUserID string, limit int) ([]clients.MemoryItem, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	if err := s.ensureTargetUserExists(ctx, targetUserID); err != nil {
		return nil, err
	}
	mems, err := s.mem.ListMemories(ctx, targetUserID, limit)
	if err != nil {
		return nil, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "view_user_memories", "")
	return mems, nil
}

func (s *Service) AdminDeleteUserMemory(ctx context.Context, actor *store.User, targetUserID string, memoryID int64) (int64, error) {
	if err := requireAdmin(actor); err != nil {
		return 0, err
	}
	if err := s.ensureTargetUserExists(ctx, targetUserID); err != nil {
		return 0, err
	}
	if memoryID <= 0 {
		return 0, fmt.Errorf("%w: memory_id must be positive", ErrInvalidInput)
	}
	n, err := s.mem.DeleteMemory(ctx, targetUserID, memoryID)
	if err != nil {
		if errors.Is(err, clients.ErrUpstreamNotFound) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	_ = s.store.AppendAuditLog(ctx, actor.ID, targetUserID, "delete_user_memory", fmt.Sprintf("%d", memoryID))
	return n, nil
}

func (s *Service) AdminListAuditLogs(ctx context.Context, actor *store.User, limit int) ([]store.AuditLog, error) {
	if err := requireAdmin(actor); err != nil {
		return nil, err
	}
	return s.store.ListAuditLogs(ctx, limit)
}

// --- Health Checks ---

func (s *Service) PingAuthDB(ctx context.Context) error  { return s.store.Ping(ctx) }
func (s *Service) PingChat(ctx context.Context) error    { return s.chat.Health(ctx) }
func (s *Service) PingMemory(ctx context.Context) error  { return s.mem.Health(ctx) }

func (s *Service) CleanupExpiredSessions(ctx context.Context) error {
	return s.store.DeleteExpiredSessions(ctx)
}

// --- Helpers ---

func (s *Service) ensureTargetUserExists(ctx context.Context, userID string) error {
	if err := ValidateID("user_id", userID); err != nil {
		return err
	}
	if _, err := s.store.GetUserByID(ctx, userID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

func (s *Service) createUserInternal(ctx context.Context, username, displayName, password, role string) (*store.User, error) {
	username = normalizeUsername(username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = username
	}
	if len([]rune(displayName)) > 80 {
		return nil, fmt.Errorf("%w: display_name too long (max 80 chars)", ErrInvalidInput)
	}
	hash, err := security.HashPassword(password, s.passwordIters)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	id, err := security.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	u, err := s.store.CreateUser(ctx, store.User{
		ID:           id,
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: hash,
		Role:         role,
		IsActive:     true,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return u, nil
}

func (s *Service) issueSession(ctx context.Context, userID string) (string, error) {
	sessID, err := security.NewUUIDv4()
	if err != nil {
		return "", err
	}
	rawToken, tokenHash, err := security.NewSessionToken()
	if err != nil {
		return "", err
	}
	err = s.store.CreateSession(ctx, store.AuthSession{
		ID:        sessID,
		UserID:    userID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(s.sessionTTL),
	})
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

func normalizeUsername(u string) string {
	return strings.ToLower(strings.TrimSpace(u))
}
