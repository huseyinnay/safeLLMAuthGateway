package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"safellm-gateway/internal/auth"
	"safellm-gateway/internal/clients"
	"safellm-gateway/internal/netguard"
	"safellm-gateway/internal/security"
	"safellm-gateway/internal/server"
	"safellm-gateway/internal/store"
)

func main() {
	netguard.LockdownGoRuntime()
	if err := netguard.LockdownProcessMemory(); err != nil {
		fatal("process memory lockdown failed: %v", err)
	}

	var (
		listenAddr          = flag.String("listen", envOr("GATEWAY_LISTEN", "127.0.0.1:8080"), "Listen address (127.0.0.1:8080, unix:///path.sock, or 0.0.0.0:8080 with --allow-container-bind)")
		allowContainerBind  = flag.Bool("allow-container-bind", envBool("ALLOW_CONTAINER_BIND", false), "Allow binding 0.0.0.0 inside container (host port must still be 127.0.0.1-bound)")
		chatSocket          = flag.String("chat-socket", envOr("CHAT_SOCKET", "/run/chat-api/chat.sock"), "Path to safeLLMChatMemoryDatabase Unix socket")
		chatTokenFile       = flag.String("chat-token-file", envOr("CHAT_TOKEN_FILE", "/run/secrets/chat_api_token"), "Path to chat-service Bearer token secret file")
		memorySocket        = flag.String("memory-socket", envOr("MEMORY_SOCKET", "/run/memory-api/memory.sock"), "Path to safeLLMMemoryDatabase Unix socket")
		memoryTokenFile     = flag.String("memory-token-file", envOr("MEMORY_TOKEN_FILE", "/run/secrets/memory_api_token"), "Path to memory-service Bearer token secret file")
		engineSocket        = flag.String("safellm-socket", envOr("SAFELLM_SOCKET", ""), "Optional path to safeLLMEngine api.sock for model catalog & admin hot-switching")
		engineTokenFile     = flag.String("safellm-token-file", envOr("SAFELLM_TOKEN_FILE", ""), "Optional path to safeLLMEngine Bearer token secret file")
		dbHost              = flag.String("db-host", envOr("DB_HOST", "postgres"), "Internal PostgreSQL host")
		dbPort              = flag.String("db-port", envOr("DB_PORT", "5432"), "Internal PostgreSQL port")
		dbUser              = flag.String("db-user", envOr("DB_USER", "auth_user"), "PostgreSQL username")
		dbName              = flag.String("db-name", envOr("DB_NAME", "auth_db"), "PostgreSQL database name")
		dbPasswordFile      = flag.String("db-password-file", envOr("DB_PASSWORD_FILE", "/run/secrets/auth_db_password"), "Path to PostgreSQL password secret file")
		corsOrigins         = flag.String("cors-origins", envOr("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"), "Comma-separated allowed browser origins for safeLLMWeb")
		cookieSecure        = flag.Bool("cookie-secure", envBool("COOKIE_SECURE", false), "Set Secure flag on session cookies (enable behind HTTPS)")
		sessionTTL          = flag.Duration("session-ttl", 24*time.Hour, "Authenticated session lifetime")
		maxUserChats        = flag.Int("max-user-concurrent-chats", auth.DefaultMaxConcurrentChatsPerUser, "Maximum simultaneous active chat/stream requests per user")
		authRateMax         = flag.Int("auth-rate-limit", 10, "Maximum failed login or register attempts per IP/username within window")
		authRateWindow      = flag.Duration("auth-rate-window", time.Minute, "Sliding window duration for login/register brute-force protection")
		allowSelfRegister   = flag.Bool("allow-self-register", envBool("ALLOW_SELF_REGISTER", true), "Allow public POST /api/auth/register for standard user accounts")
		bootstrapAdminUser  = flag.String("bootstrap-admin-user", envOr("BOOTSTRAP_ADMIN_USER", "admin"), "Initial admin username created if no admin exists")
		bootstrapAdminPwFil = flag.String("bootstrap-admin-password-file", envOr("BOOTSTRAP_ADMIN_PASSWORD_FILE", ""), "Optional 0600 secret file with initial admin password")
	)
	flag.Parse()

	endpoint, err := netguard.ValidateListenEndpoint(*listenAddr, *allowContainerBind)
	if err != nil {
		fatal("invalid --listen endpoint: %v", err)
	}

	dbPass, err := security.ReadSecretString(*dbPasswordFile)
	if err != nil {
		fatal("failed loading PostgreSQL password secret: %v", err)
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		url.QueryEscape(*dbUser),
		url.QueryEscape(dbPass),
		*dbHost,
		*dbPort,
		url.PathEscape(*dbName),
	)

	chatToken, err := security.ReadSecretString(*chatTokenFile)
	if err != nil {
		fatal("failed loading chat-service API token: %v", err)
	}
	chatClient, err := clients.NewUnixChatClient(*chatSocket, chatToken, 3*time.Minute)
	if err != nil {
		fatal("failed initializing chat-service client: %v", err)
	}

	memoryToken, err := security.ReadSecretString(*memoryTokenFile)
	if err != nil {
		fatal("failed loading memory-service API token: %v", err)
	}
	memClient, err := clients.NewUnixMemoryClient(*memorySocket, memoryToken, 15*time.Second)
	if err != nil {
		fatal("failed initializing memory-service client: %v", err)
	}

	var engineClient clients.EngineClient
	if *engineSocket != "" {
		var engTok string
		if *engineTokenFile != "" {
			engTok, err = security.ReadSecretString(*engineTokenFile)
			if err != nil {
				fatal("failed loading safeLLMEngine API token: %v", err)
			}
		}
		engineClient, err = clients.NewUnixEngineClient(*engineSocket, engTok, 15*time.Second)
		if err != nil {
			fatal("failed initializing safeLLMEngine client: %v", err)
		}
	}

	pgStore, err := connectPostgresWithRetry(dsn, 30*time.Second)
	if err != nil {
		fatal("failed connecting to internal auth_db PostgreSQL: %v", err)
	}
	defer pgStore.Close()

	authSvc, err := auth.NewService(auth.Config{
		Store:                     pgStore,
		ChatClient:                chatClient,
		MemoryClient:              memClient,
		EngineClient:              engineClient,
		SessionTTL:                *sessionTTL,
		AllowSelfRegister:         *allowSelfRegister,
		MaxConcurrentChatsPerUser: *maxUserChats,
	})
	if err != nil {
		fatal("failed initializing auth service: %v", err)
	}

	if *bootstrapAdminPwFil != "" {
		adminPass, err := security.ReadSecretString(*bootstrapAdminPwFil)
		if err != nil {
			fatal("failed loading bootstrap admin password: %v", err)
		}
		bootCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		created, err := authSvc.EnsureBootstrapAdmin(bootCtx, *bootstrapAdminUser, adminPass)
		cancel()
		if err != nil {
			fatal("failed ensuring bootstrap admin: %v", err)
		}
		if created {
			fmt.Fprintf(os.Stderr, "[gatewayd] bootstrap admin created: username=%s\n", *bootstrapAdminUser)
		}
	}

	var origins []string
	for _, o := range strings.Split(*corsOrigins, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	srv, err := server.New(server.Config{
		Endpoint:            endpoint,
		Service:             authSvc,
		AllowedOrigins:      origins,
		CookieSecure:        *cookieSecure,
		AuthRateLimitMax:    *authRateMax,
		AuthRateLimitWindow: *authRateWindow,
	})
	if err != nil {
		fatal("failed initializing HTTP gateway server: %v", err)
	}

	// Periodic cleanup of expired sessions in the background.
	cleanupStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = authSvc.CleanupExpiredSessions(ctx)
				cancel()
			case <-cleanupStop:
				return
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[gatewayd] started | listen=%s://%s | rbac=user,admin | audit_log=ENABLED | prompt_logging=DISABLED\n",
			endpoint.Network, endpoint.Address)
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		close(cleanupStop)
		if err != nil {
			fatal("server exited with error: %v", err)
		}
	case sig := <-sigCh:
		close(cleanupStop)
		fmt.Fprintf(os.Stderr, "[gatewayd] received signal %s; shutting down gracefully...\n", sig)
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}
}

func connectPostgresWithRetry(dsn string, maxWait time.Duration) (*store.PostgresStore, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, err := store.NewPostgresStore(ctx, dsn)
		cancel()
		if err == nil {
			return st, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(1 * time.Second)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	default:
		return fallback
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[gatewayd] FATAL: "+format+"\n", args...)
	os.Exit(1)
}
