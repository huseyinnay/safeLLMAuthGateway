package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"safellm-gateway/internal/auth"
	"safellm-gateway/internal/netguard"
	"safellm-gateway/internal/ratelimit"
	"safellm-gateway/internal/security"
	"safellm-gateway/internal/store"
)

const SessionCookieName = "safellm_session"

type ctxKeyActor struct{}

// Config configures the Auth + RBAC + BFF Gateway HTTP server.
type Config struct {
	Endpoint            *netguard.EndpointSpec
	Service             *auth.Service
	AllowedOrigins      []string
	CookieSecure        bool
	MaxRequestSize      int64
	RequestTimeout      time.Duration
	AuthRateLimitMax    int           // Max failed logins / register attempts per window (default 10)
	AuthRateLimitWindow time.Duration // Sliding window duration (default 1m)
}

// Server exposes the authenticated BFF HTTP API for safeLLMWeb.
type Server struct {
	cfg            Config
	allowedOrigins map[string]bool
	authLimiter    *ratelimit.Limiter
	httpSrv        *http.Server
	listener       net.Listener
}

// New creates a new Auth + API Gateway (BFF) server.
func New(cfg Config) (*Server, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("server: validated endpoint is required")
	}
	if cfg.Service == nil {
		return nil, errors.New("server: auth service is required")
	}
	if cfg.MaxRequestSize <= 0 {
		cfg.MaxRequestSize = 1 * 1024 * 1024 // 1 MiB
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 3 * time.Minute
	}

	origins := make(map[string]bool, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		trimmed := strings.TrimRight(strings.TrimSpace(o), "/")
		if trimmed != "" {
			origins[trimmed] = true
		}
	}

	s := &Server{
		cfg:            cfg,
		allowedOrigins: origins,
		authLimiter: ratelimit.New(ratelimit.Config{
			MaxAttempts: cfg.AuthRateLimitMax,
			Window:      cfg.AuthRateLimitWindow,
		}),
	}

	mux := http.NewServeMux()
	// Public endpoints
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Authenticated user-scoped endpoints (user_id always comes from session cookie)
	mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("GET /api/models", s.requireAuth(s.handleListModels))
	mux.HandleFunc("POST /api/chat", s.requireAuth(s.handleChat))
	mux.HandleFunc("POST /api/chat/stream", s.requireAuth(s.handleChatStream))
	mux.HandleFunc("GET /api/sessions", s.requireAuth(s.handleListMySessions))
	mux.HandleFunc("GET /api/sessions/{session_id}/messages", s.requireAuth(s.handleListMySessionMessages))
	mux.HandleFunc("DELETE /api/sessions/{session_id}", s.requireAuth(s.handleDeleteMySession))
	mux.HandleFunc("DELETE /api/sessions", s.requireAuth(s.handleDeleteAllMySessions))
	mux.HandleFunc("GET /api/memories", s.requireAuth(s.handleListMyMemories))
	mux.HandleFunc("DELETE /api/memories/{memory_id}", s.requireAuth(s.handleDeleteMyMemory))
	mux.HandleFunc("DELETE /api/memories", s.requireAuth(s.handleDeleteAllMyMemories))

	// Admin-only RBAC endpoints (role == 'admin', with immutable audit logging)
	mux.HandleFunc("POST /api/admin/models/switch", s.requireAdmin(s.handleAdminSwitchModel))
	mux.HandleFunc("GET /api/admin/users", s.requireAdmin(s.handleAdminListUsers))
	mux.HandleFunc("POST /api/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	mux.HandleFunc("PATCH /api/admin/users/{user_id}/role", s.requireAdmin(s.handleAdminUpdateRole))
	mux.HandleFunc("PATCH /api/admin/users/{user_id}/status", s.requireAdmin(s.handleAdminUpdateStatus))
	mux.HandleFunc("DELETE /api/admin/users/{user_id}", s.requireAdmin(s.handleAdminDeleteUser))
	mux.HandleFunc("GET /api/admin/users/{user_id}/sessions", s.requireAdmin(s.handleAdminListUserSessions))
	mux.HandleFunc("GET /api/admin/users/{user_id}/sessions/{session_id}/messages", s.requireAdmin(s.handleAdminListUserSessionMessages))
	mux.HandleFunc("DELETE /api/admin/users/{user_id}/sessions/{session_id}", s.requireAdmin(s.handleAdminDeleteUserSession))
	mux.HandleFunc("GET /api/admin/users/{user_id}/memories", s.requireAdmin(s.handleAdminListUserMemories))
	mux.HandleFunc("DELETE /api/admin/users/{user_id}/memories/{memory_id}", s.requireAdmin(s.handleAdminDeleteUserMemory))
	mux.HandleFunc("GET /api/admin/audit-logs", s.requireAdmin(s.handleAdminListAuditLogs))

	s.httpSrv = &http.Server{
		Handler:           s.withGlobalMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	return s, nil
}

func (s *Server) Handler() http.Handler { return s.httpSrv.Handler }

func (s *Server) Start() error {
	ep := s.cfg.Endpoint
	if ep.Network == "unix" {
		parent := filepath.Dir(ep.Address)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("server: create socket dir %q failed: %w", parent, err)
		}
		if err := os.Chmod(parent, 0o700); err != nil {
			return fmt.Errorf("server: chmod 0700 on %q failed: %w", parent, err)
		}
		_ = os.Remove(ep.Address)
	}

	ln, err := net.Listen(ep.Network, ep.Address)
	if err != nil {
		return fmt.Errorf("server: listen failed on %s://%s: %w", ep.Network, ep.Address, err)
	}

	if ep.Network == "unix" {
		if err := os.Chmod(ep.Address, 0o600); err != nil {
			_ = ln.Close()
			return fmt.Errorf("server: chmod 0600 on unix socket failed: %w", err)
		}
	}

	s.listener = ln
	err = s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	if s.cfg.Endpoint.Network == "unix" {
		_ = os.Remove(s.cfg.Endpoint.Address)
	}
	return err
}

// withGlobalMiddleware applies security headers, strict allowlist CORS, and Origin CSRF checks.
func (s *Server) withGlobalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")

		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			if s.allowedOrigins[origin] {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Requested-With")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				w.Header().Set("Vary", "Origin")
			} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractSessionToken(r)
		if token == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()

		user, err := s.cfg.Service.Authenticate(ctx, token)
		if err != nil {
			if errors.Is(err, auth.ErrAccountDisabled) {
				s.clearSessionCookie(w)
				writeJSONError(w, http.StatusForbidden, "account is disabled")
				return
			}
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}

		reqWithActor := r.WithContext(context.WithValue(r.Context(), ctxKeyActor{}, user))
		next(w, reqWithActor)
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		actor := actorFromContext(r.Context())
		if actor == nil || actor.Role != store.RoleAdmin {
			writeJSONError(w, http.StatusForbidden, "admin role required")
			return
		}
		next(w, r)
	})
}

func actorFromContext(ctx context.Context) *store.User {
	u, _ := ctx.Value(ctxKeyActor{}).(*store.User)
	return u
}

func extractSessionToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func (s *Server) setSessionCookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   int(s.cfg.Service.SessionTTL().Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// --- Public Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	authDBOK := s.cfg.Service.PingAuthDB(ctx) == nil
	chatOK := s.cfg.Service.PingChat(ctx) == nil
	memOK := s.cfg.Service.PingMemory(ctx) == nil

	status := http.StatusOK
	state := "ok"
	if !authDBOK || !chatOK || !memOK {
		status = http.StatusServiceUnavailable
		state = "degraded"
	}

	writeJSON(w, status, map[string]any{
		"status":         state,
		"auth_db":        authDBOK,
		"chat_service":   chatOK,
		"memory_service": memOK,
		"prompt_logging": "disabled",
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	ipKey := "reg_ip:" + clientIP(r)
	if ok, retryAfter := s.authLimiter.Allow(ipKey, time.Now()); !ok {
		writeRateLimitError(w, retryAfter)
		return
	}

	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	user, rawToken, err := s.cfg.Service.Register(ctx, body.Username, body.DisplayName, body.Password)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	s.setSessionCookie(w, rawToken)
	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ipKey := "login_ip:" + clientIP(r)
	if ok, retryAfter := s.authLimiter.Check(ipKey, now); !ok {
		writeRateLimitError(w, retryAfter)
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}

	normUser := strings.ToLower(strings.TrimSpace(body.Username))
	userKey := "login_user:" + normUser
	if normUser != "" {
		if ok, retryAfter := s.authLimiter.Check(userKey, now); !ok {
			writeRateLimitError(w, retryAfter)
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	user, rawToken, err := s.cfg.Service.Login(ctx, body.Username, body.Password)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) {
			s.authLimiter.RecordFailure(ipKey, time.Now())
			if normUser != "" {
				s.authLimiter.RecordFailure(userKey, time.Now())
			}
		}
		writeServiceError(w, err)
		return
	}

	if normUser != "" {
		s.authLimiter.Reset(userKey)
	}
	s.setSessionCookie(w, rawToken)
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token := extractSessionToken(r)
	if token != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_ = s.cfg.Service.Logout(ctx, token)
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"user": actorFromContext(r.Context())})
}

func (s *Server) handleListModels(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	cat, err := s.cfg.Service.ListModels(ctx, actorFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cat)
}

func (s *Server) handleAdminSwitchModel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Model string `json:"model"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	cat, err := s.cfg.Service.AdminSwitchModel(ctx, actorFromContext(r.Context()), body.Model)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, cat)
}

// --- Authenticated User Handlers ---

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	var req auth.UserChatInput
	if !s.decodeJSON(w, r, &req) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()

	resp, err := s.cfg.Service.Chat(ctx, actorFromContext(r.Context()), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleChatStream(w http.ResponseWriter, r *http.Request) {
	var req auth.UserChatInput
	if !s.decodeJSON(w, r, &req) {
		return
	}

	flusher, canFlush := w.(http.Flusher)
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()

	headersSent := false
	err := s.cfg.Service.ChatStream(ctx, actorFromContext(r.Context()), req, func(chunk []byte) error {
		if !headersSent {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Accel-Buffering", "no")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			headersSent = true
		}
		if _, wErr := w.Write(chunk); wErr != nil {
			return wErr
		}
		if canFlush {
			flusher.Flush()
		}
		return nil
	})
	if err != nil && !headersSent {
		writeServiceError(w, err)
	}
}

func (s *Server) handleListMySessions(w http.ResponseWriter, r *http.Request) {
	limit, ok := parseLimit(r, 50)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	sessions, err := s.cfg.Service.ListMySessions(ctx, actorFromContext(r.Context()), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":    len(sessions),
		"sessions": sessions,
	})
}

func (s *Server) handleListMySessionMessages(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	msgs, err := s.cfg.Service.ListMySessionMessages(ctx, actorFromContext(r.Context()), sessionID, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sessionID,
		"count":      len(msgs),
		"messages":   msgs,
	})
}

func (s *Server) handleDeleteMySession(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteMySession(ctx, actorFromContext(r.Context()), sessionID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sessionID,
		"deleted":    deleted,
	})
}

func (s *Server) handleDeleteAllMySessions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteAllMySessions(ctx, actorFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handleListMyMemories(w http.ResponseWriter, r *http.Request) {
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	memories, err := s.cfg.Service.ListMyMemories(ctx, actorFromContext(r.Context()), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":    len(memories),
		"memories": memories,
	})
}

func (s *Server) handleDeleteMyMemory(w http.ResponseWriter, r *http.Request) {
	memID, err := strconv.ParseInt(r.PathValue("memory_id"), 10, 64)
	if err != nil || memID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid memory_id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteMyMemory(ctx, actorFromContext(r.Context()), memID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"memory_id": memID,
		"deleted":   deleted,
	})
}

func (s *Server) handleDeleteAllMyMemories(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteAllMyMemories(ctx, actorFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// --- Admin-Only RBAC Handlers ---

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	users, err := s.cfg.Service.AdminListUsers(ctx, actorFromContext(r.Context()), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count": len(users),
		"users": users,
	})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	u, err := s.cfg.Service.AdminCreateUser(ctx, actorFromContext(r.Context()), body.Username, body.DisplayName, body.Password, body.Role)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAdminUpdateRole(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	var body struct {
		Role string `json:"role"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if err := s.cfg.Service.AdminUpdateUserRole(ctx, actorFromContext(r.Context()), targetUserID, body.Role); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": targetUserID,
		"role":    body.Role,
	})
}

func (s *Server) handleAdminUpdateStatus(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	var body struct {
		IsActive bool `json:"is_active"`
	}
	if !s.decodeJSON(w, r, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if err := s.cfg.Service.AdminUpdateUserActive(ctx, actorFromContext(r.Context()), targetUserID, body.IsActive); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":   targetUserID,
		"is_active": body.IsActive,
	})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	res, err := s.cfg.Service.AdminDeleteUser(ctx, actorFromContext(r.Context()), targetUserID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":               true,
		"user_id":               res.UserID,
		"chat_sessions_deleted": res.SessionsDeleted,
		"memories_deleted":      res.MemoriesDeleted,
	})
}

func (s *Server) handleAdminListUserSessions(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	limit, ok := parseLimit(r, 50)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	sessions, err := s.cfg.Service.AdminListUserSessions(ctx, actorFromContext(r.Context()), targetUserID, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  targetUserID,
		"count":    len(sessions),
		"sessions": sessions,
	})
}

func (s *Server) handleAdminListUserSessionMessages(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	sessionID := r.PathValue("session_id")
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	msgs, err := s.cfg.Service.AdminListUserSessionMessages(ctx, actorFromContext(r.Context()), targetUserID, sessionID, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":    targetUserID,
		"session_id": sessionID,
		"count":      len(msgs),
		"messages":   msgs,
	})
}

func (s *Server) handleAdminDeleteUserSession(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	sessionID := r.PathValue("session_id")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.AdminDeleteUserSession(ctx, actorFromContext(r.Context()), targetUserID, sessionID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":    targetUserID,
		"session_id": sessionID,
		"deleted":    deleted,
	})
}

func (s *Server) handleAdminListUserMemories(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	memories, err := s.cfg.Service.AdminListUserMemories(ctx, actorFromContext(r.Context()), targetUserID, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  targetUserID,
		"count":    len(memories),
		"memories": memories,
	})
}

func (s *Server) handleAdminDeleteUserMemory(w http.ResponseWriter, r *http.Request) {
	targetUserID := r.PathValue("user_id")
	memID, err := strconv.ParseInt(r.PathValue("memory_id"), 10, 64)
	if err != nil || memID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid memory_id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.AdminDeleteUserMemory(ctx, actorFromContext(r.Context()), targetUserID, memID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":   targetUserID,
		"memory_id": memID,
		"deleted":   deleted,
	})
}

func (s *Server) handleAdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, ok := parseLimit(r, 100)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	logs, err := s.cfg.Service.AdminListAuditLogs(ctx, actorFromContext(r.Context()), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":      len(logs),
		"audit_logs": logs,
	})
}

// --- Helpers ---

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestSize)
	defer r.Body.Close()

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request payload invalid or exceeds size limit")
		return false
	}
	defer security.Wipe(payload)

	if err := json.Unmarshal(payload, dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body must be valid JSON")
		return false
	}
	return true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, auth.ErrUnauthorized):
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials or session")
	case errors.Is(err, auth.ErrAccountDisabled):
		writeJSONError(w, http.StatusForbidden, "account is disabled")
	case errors.Is(err, auth.ErrRegisterDisabled):
		writeJSONError(w, http.StatusForbidden, "self-registration is disabled")
	case errors.Is(err, auth.ErrForbidden):
		writeJSONError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, auth.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "resource not found")
	case errors.Is(err, auth.ErrConflict):
		writeJSONError(w, http.StatusConflict, "username already exists")
	case errors.Is(err, auth.ErrTooManyRequests):
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
	default:
		writeJSONError(w, http.StatusBadGateway, "upstream or internal service error")
	}
}

func parseLimit(r *http.Request, fallback int) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return fallback, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"error": map[string]any{
			"message": msg,
			"code":    code,
		},
	})
}

func writeRateLimitError(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int(retryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSONError(w, http.StatusTooManyRequests, "too many authentication attempts; please wait before retrying")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "local"
}
