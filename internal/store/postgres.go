package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"safellm-gateway/internal/netguard"
	"safellm-gateway/internal/pgwire"
)

const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: already exists")
)

// User represents a registered account in auth_db.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	IsActive     bool      `json:"is_active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AuthSession represents a server-side authenticated browser session.
type AuthSession struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	TokenHash  string    `json:"-"`
	ExpiresAt  time.Time `json:"expires_at"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// AuditLog records privileged admin actions without ever storing prompt/memory plaintext.
type AuditLog struct {
	ID            int64     `json:"id"`
	AdminUserID   string    `json:"admin_user_id"`
	AdminUsername string    `json:"admin_username,omitempty"`
	TargetUserID  string    `json:"target_user_id"`
	Action        string    `json:"action"`
	ResourceID    string    `json:"resource_id,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Store defines auth_db persistence operations.
type Store interface {
	CreateUser(ctx context.Context, u User) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByID(ctx context.Context, userID string) (*User, error)
	ListUsers(ctx context.Context, limit int) ([]User, error)
	CountAdmins(ctx context.Context) (int64, error)
	UpdateUserRole(ctx context.Context, userID, role string) error
	UpdateUserActive(ctx context.Context, userID string, isActive bool) error
	DeleteUser(ctx context.Context, userID string) error

	CreateSession(ctx context.Context, s AuthSession) error
	GetSessionWithUser(ctx context.Context, tokenHash string) (*AuthSession, *User, error)
	TouchSession(ctx context.Context, sessionID string) error
	DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	DeleteExpiredSessions(ctx context.Context) error

	AppendAuditLog(ctx context.Context, adminUserID, targetUserID, action, resourceID string) error
	ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error)

	Ping(ctx context.Context) error
	Close()
}

// PostgresStore implements Store using the stdlib-only pgwire client over private networks.
type PostgresStore struct {
	pool *pgwire.Pool
}

// NewPostgresStore connects to auth_db PostgreSQL using PrivateOnlyDialContext and ensures schema.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	cfg, err := pgwire.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: invalid database DSN: %w", err)
	}
	cfg.MaxConns = 16
	cfg.DialFunc = netguard.PrivateOnlyDialContext

	pool, err := pgwire.NewPool(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: pool creation failed: %w", err)
	}

	s := &PostgresStore{pool: pool}
	if err := s.EnsureSchema(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: schema initialization failed: %w", err)
	}
	return s, nil
}

// EnsureSchema idempotently initializes users, auth_sessions, and admin_audit_logs tables.
func (s *PostgresStore) EnsureSchema(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS users (
    id            TEXT        PRIMARY KEY,
    username      TEXT        NOT NULL UNIQUE,
    display_name  TEXT        NOT NULL,
    password_hash TEXT        NOT NULL,
    role          TEXT        NOT NULL CHECK (role IN ('user', 'admin')),
    is_active     BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_role_created
    ON users (role, created_at DESC);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id           TEXT        PRIMARY KEY,
    user_id      TEXT        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT        NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user
    ON auth_sessions (user_id);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires
    ON auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id             BIGSERIAL   PRIMARY KEY,
    admin_user_id  TEXT        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_user_id TEXT        NOT NULL,
    action         TEXT        NOT NULL,
    resource_id    TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created
    ON admin_audit_logs (created_at DESC, id DESC);
`
	_, err := s.pool.ExecSimple(ctx, ddl)
	return err
}

func (s *PostgresStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }
func (s *PostgresStore) Close()                         { s.pool.Close() }

func (s *PostgresStore) CreateUser(ctx context.Context, u User) (*User, error) {
	const q = `
INSERT INTO users (id, username, display_name, password_hash, role, is_active, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
RETURNING id, username, display_name, password_hash, role, is_active, created_at, updated_at
`
	row, err := s.pool.QueryRow(ctx, q, u.ID, u.Username, u.DisplayName, u.PasswordHash, u.Role, u.IsActive)
	if err != nil {
		if strings.Contains(err.Error(), "SQLSTATE 23505") {
			return nil, ErrConflict
		}
		return nil, fmt.Errorf("store: create user failed: %w", err)
	}
	return scanUser(row)
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	row, err := s.pool.QueryRow(ctx, `
SELECT id, username, display_name, password_hash, role, is_active, created_at, updated_at
FROM users
WHERE username = $1
`, username)
	if err != nil {
		if errors.Is(err, pgwire.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: get user by username failed: %w", err)
	}
	return scanUser(row)
}

func (s *PostgresStore) GetUserByID(ctx context.Context, userID string) (*User, error) {
	row, err := s.pool.QueryRow(ctx, `
SELECT id, username, display_name, password_hash, role, is_active, created_at, updated_at
FROM users
WHERE id = $1
`, userID)
	if err != nil {
		if errors.Is(err, pgwire.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: get user by id failed: %w", err)
	}
	return scanUser(row)
}

func (s *PostgresStore) ListUsers(ctx context.Context, limit int) ([]User, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, username, display_name, password_hash, role, is_active, created_at, updated_at
FROM users
ORDER BY created_at DESC
LIMIT $1
`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list users failed: %w", err)
	}
	out := make([]User, 0, len(rows))
	for _, r := range rows {
		u, err := scanUser(r)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, nil
}

func (s *PostgresStore) CountAdmins(ctx context.Context) (int64, error) {
	row, err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE`)
	if err != nil {
		return 0, fmt.Errorf("store: count admins failed: %w", err)
	}
	n, err := strconv.ParseInt(string(row[0]), 10, 64)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PostgresStore) UpdateUserRole(ctx context.Context, userID, role string) error {
	n, err := s.pool.Exec(ctx, `UPDATE users SET role = $1, updated_at = NOW() WHERE id = $2`, role, userID)
	if err != nil {
		return fmt.Errorf("store: update user role failed: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) UpdateUserActive(ctx context.Context, userID string, isActive bool) error {
	n, err := s.pool.Exec(ctx, `UPDATE users SET is_active = $1, updated_at = NOW() WHERE id = $2`, isActive, userID)
	if err != nil {
		return fmt.Errorf("store: update user active failed: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) DeleteUser(ctx context.Context, userID string) error {
	n, err := s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	if err != nil {
		return fmt.Errorf("store: delete user failed: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) CreateSession(ctx context.Context, sess AuthSession) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO auth_sessions (id, user_id, token_hash, expires_at, created_at, last_seen_at)
VALUES ($1, $2, $3, $4::timestamptz, NOW(), NOW())
`, sess.ID, sess.UserID, sess.TokenHash, sess.ExpiresAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("store: create session failed: %w", err)
	}
	return nil
}

func (s *PostgresStore) GetSessionWithUser(ctx context.Context, tokenHash string) (*AuthSession, *User, error) {
	const q = `
SELECT
    s.id, s.user_id, s.token_hash, s.expires_at, s.created_at, s.last_seen_at,
    u.id, u.username, u.display_name, u.password_hash, u.role, u.is_active, u.created_at, u.updated_at
FROM auth_sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1 AND s.expires_at > NOW()
`
	row, err := s.pool.QueryRow(ctx, q, tokenHash)
	if err != nil {
		if errors.Is(err, pgwire.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, fmt.Errorf("store: lookup session failed: %w", err)
	}
	if len(row) < 14 {
		return nil, nil, errors.New("store: unexpected session join column count")
	}

	expiresAt, err := pgwire.ParseTimestamptz(row[3])
	if err != nil {
		return nil, nil, err
	}
	createdAt, err := pgwire.ParseTimestamptz(row[4])
	if err != nil {
		return nil, nil, err
	}
	lastSeenAt, err := pgwire.ParseTimestamptz(row[5])
	if err != nil {
		return nil, nil, err
	}
	sess := &AuthSession{
		ID:         string(row[0]),
		UserID:     string(row[1]),
		TokenHash:  string(row[2]),
		ExpiresAt:  expiresAt,
		CreatedAt:  createdAt,
		LastSeenAt: lastSeenAt,
	}
	u, err := scanUser(row[6:14])
	if err != nil {
		return nil, nil, err
	}
	return sess, u, nil
}

func (s *PostgresStore) TouchSession(ctx context.Context, sessionID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE auth_sessions SET last_seen_at = NOW() WHERE id = $1`, sessionID)
	return err
}

func (s *PostgresStore) DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM auth_sessions WHERE token_hash = $1`, tokenHash)
	return err
}

func (s *PostgresStore) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM auth_sessions WHERE user_id = $1`, userID)
	return err
}

func (s *PostgresStore) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM auth_sessions WHERE expires_at <= NOW()`)
	return err
}

func (s *PostgresStore) AppendAuditLog(ctx context.Context, adminUserID, targetUserID, action, resourceID string) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO admin_audit_logs (admin_user_id, target_user_id, action, resource_id, created_at)
VALUES ($1, $2, $3, $4, NOW())
`, adminUserID, targetUserID, action, resourceID)
	if err != nil {
		return fmt.Errorf("store: append audit log failed: %w", err)
	}
	return nil
}

func (s *PostgresStore) ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	const q = `
SELECT a.id, a.admin_user_id, u.username, a.target_user_id, a.action, a.resource_id, a.created_at
FROM admin_audit_logs a
LEFT JOIN users u ON u.id = a.admin_user_id
ORDER BY a.id DESC
LIMIT $1
`
	rows, err := s.pool.Query(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list audit logs failed: %w", err)
	}
	out := make([]AuditLog, 0, len(rows))
	for _, r := range rows {
		if len(r) < 7 {
			return nil, errors.New("store: unexpected audit log column count")
		}
		id, err := strconv.ParseInt(string(r[0]), 10, 64)
		if err != nil {
			return nil, err
		}
		createdAt, err := pgwire.ParseTimestamptz(r[6])
		if err != nil {
			return nil, err
		}
		out = append(out, AuditLog{
			ID:            id,
			AdminUserID:   string(r[1]),
			AdminUsername: string(r[2]),
			TargetUserID:  string(r[3]),
			Action:        string(r[4]),
			ResourceID:    string(r[5]),
			CreatedAt:     createdAt,
		})
	}
	return out, nil
}

func scanUser(row [][]byte) (*User, error) {
	if len(row) < 8 {
		return nil, errors.New("store: unexpected user column count")
	}
	createdAt, err := pgwire.ParseTimestamptz(row[6])
	if err != nil {
		return nil, err
	}
	updatedAt, err := pgwire.ParseTimestamptz(row[7])
	if err != nil {
		return nil, err
	}
	return &User{
		ID:           string(row[0]),
		Username:     string(row[1]),
		DisplayName:  string(row[2]),
		PasswordHash: string(row[3]),
		Role:         string(row[4]),
		IsActive:     parsePGBool(row[5]),
		CreatedAt:    createdAt,
		UpdatedAt:    updatedAt,
	}, nil
}

func parsePGBool(raw []byte) bool {
	s := strings.ToLower(strings.TrimSpace(string(raw)))
	return s == "t" || s == "true" || s == "1"
}
