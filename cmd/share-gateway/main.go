package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/admin"
	"github.com/a-elsheikh/ziti-share/internal/auth"
	"github.com/a-elsheikh/ziti-share/internal/config"
	"github.com/a-elsheikh/ziti-share/internal/proxy"
	"github.com/a-elsheikh/ziti-share/internal/settings"
	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "import-http-shares" {
		cfg, err := config.Load()
		if err == nil {
			var n int
			n, err = shares.ImportHTTP(os.Stdin, cfg.PublicDomain, filepath.Join(cfg.StateDir, "http-shares.json"))
			if err == nil {
				fmt.Printf("Imported %d non-expiring HTTP shares.\n", n)
				return
			}
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		target := ""
		if len(os.Args) > 2 {
			target = os.Args[2]
		} else {
			listen := os.Getenv("SHARE_GATEWAY_LISTEN")
			if listen == "" {
				listen = ":8443"
			}
			_, port, err := net.SplitHostPort(listen)
			if err != nil {
				fmt.Fprintln(os.Stderr, "SHARE_GATEWAY_LISTEN:", err)
				os.Exit(2)
			}
			target = "http://127.0.0.1:" + port + "/healthz"
		}
		client := http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(target)
		if err != nil || resp.StatusCode != http.StatusOK {
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
			} else {
				resp.Body.Close()
				fmt.Fprintln(os.Stderr, resp.Status)
			}
			os.Exit(1)
		}
		resp.Body.Close()
		return
	}
	if err := run(); err != nil {
		slog.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	zm, err := ziti.NewRESTManager(cfg)
	if err != nil {
		return err
	}
	sessions := auth.NewStore()
	preferences, err := settings.Open(filepath.Join(cfg.StateDir, "settings.json"))
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	restoreCtx, stopRestore := context.WithCancel(context.Background())
	defer stopRestore()
	var restoration sync.WaitGroup
	var ready atomic.Bool
	var stopping atomic.Bool
	var bootstrapMu sync.Mutex
	var stateMu sync.RWMutex
	var manager *shares.Manager
	var adminHandler *admin.Handler
	var proxyHandler *proxy.Handler
	var adminUsername string
	preferences.OnChange(func(v settings.Values) {
		zm.SetServiceRoles(v.ServiceRoles)
		sessions.SetLifetimes(v.SessionIdle, v.SessionLifetime)
		stateMu.RLock()
		defer stateMu.RUnlock()
		if manager != nil {
			manager.SetLimits(v.MaxShares, v.MaxTTL)
		}
	})
	currentAdmin := func() *admin.Handler { stateMu.RLock(); defer stateMu.RUnlock(); return adminHandler }
	login := func(ctx context.Context, username, password string) (*admin.Handler, error) {
		bootstrapMu.Lock()
		defer bootstrapMu.Unlock()
		if stopping.Load() {
			return nil, errors.New("gateway is shutting down")
		}
		stateMu.RLock()
		existing, authorizedUsername := adminHandler, adminUsername
		stateMu.RUnlock()
		if existing != nil && username != authorizedUsername {
			return nil, errors.New("gateway is already owned by another controller account")
		}
		if err := zm.AuthenticateCredentials(ctx, username, password); err != nil {
			return nil, fmt.Errorf("OpenZiti authentication failed: %w", err)
		}
		if existing != nil {
			return existing, nil
		}
		info, err := zm.ControllerInfo(ctx)
		if err != nil {
			zm.ClearCredentials()
			return nil, fmt.Errorf("controller compatibility: %w", err)
		}
		if err := zm.CleanupMarkedResources(ctx); err != nil {
			zm.ClearCredentials()
			return nil, fmt.Errorf("OpenZiti login succeeded, but startup garbage collection failed: %w", err)
		}
		limits := preferences.Get()
		newManager := shares.New(zm, cfg.PublicDomain, limits.MaxShares, cfg.MaxConnections, limits.MaxTTL, cfg.CleanupInterval)
		newManager.ReserveAdminHost(cfg.AdminHost)
		aliases, err := shares.OpenAliases(cfg.AliasFile, newManager)
		if err == nil {
			httpFile := filepath.Join(cfg.StateDir, "http-shares.json")
			if filepath.Clean(cfg.AliasFile) == httpFile {
				err = errors.New("SSH and HTTP share stores require separate files")
			} else {
				err = newManager.OpenHTTP(httpFile)
			}
		}
		if err != nil {
			log.Error("cannot load saved shares", "error", err)
			_ = newManager.Shutdown(context.Background())
			zm.ClearCredentials()
			return nil, err
		}
		newAdmin, err := admin.New(admin.Options{Manager: newManager, Aliases: aliases, Ziti: zm, Sessions: sessions, Settings: preferences, Controller: info, Facts: facts(cfg, info), ProvisionTimeout: cfg.ProvisionTimeout, Log: log})
		if err != nil {
			_ = newManager.Shutdown(context.Background())
			zm.ClearCredentials()
			return nil, err
		}
		newProxy := proxy.New(newManager, cfg.PublicDomain, cfg.MaxBodyBytes, cfg.MaxTotalConnections, cfg.UpstreamHeaderTimeout, cfg.SSHDialTimeout, log)
		stateMu.Lock()
		manager, adminHandler, proxyHandler, adminUsername = newManager, newAdmin, newProxy, username
		stateMu.Unlock()
		ready.Store(true)
		restoration.Add(1)
		go func() {
			defer restoration.Done()
			newManager.RestoreHTTP(restoreCtx, cfg.ProvisionTimeout)
			aliases.Restore(restoreCtx, cfg.ProvisionTimeout)
		}()
		log.Info("gateway unlocked", "controller_version", info.Version)
		return newAdmin, nil
	}
	bootstrapHandler, err := admin.NewBootstrap(login, currentAdmin, admin.TrustedProxies{Header: cfg.ClientIPHeader, Networks: cfg.TrustedProxies}, log)
	if err != nil {
		return err
	}
	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostname(r.Host)
		adminHost := strings.EqualFold(host, cfg.AdminHost)
		localHost := host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
		if (adminHost || localHost) && r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		if (adminHost || localHost) && r.URL.Path == "/readyz" {
			if !ready.Load() {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		if adminHost {
			bootstrapHandler.ServeHTTP(w, r)
			return
		}
		if localHost {
			http.NotFound(w, r)
			return
		}
		stateMu.RLock()
		handler := proxyHandler
		stateMu.RUnlock()
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		r.Header.Del(cfg.ClientIPHeader) // Shared applications never learn it.
		handler.ServeHTTP(w, r)
	})
	server := &http.Server{Addr: cfg.Listen, Handler: dispatch, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20}
	errCh := make(chan error, 1)
	go func() {
		log.Info("gateway awaiting OpenZiti login", "listen", cfg.Listen, "admin_host", cfg.AdminHost)
		errCh <- server.ListenAndServe()
	}()
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case <-sigCtx.Done():
	case err = <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	stopping.Store(true)
	ready.Store(false)
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()
	bootstrapMu.Lock()
	stopRestore()
	restoration.Wait()
	stateMu.RLock()
	activeManager := manager
	stateMu.RUnlock()
	var cleanupErr error
	if activeManager != nil {
		cleanupErr = activeManager.Shutdown(shutdownCtx)
	}
	zm.ClearCredentials()
	sessions.Clear()
	bootstrapMu.Unlock()
	serverErr := server.Shutdown(shutdownCtx)
	if cleanupErr != nil {
		log.Error("shutdown resource cleanup incomplete; startup cleanup will retry", "error", cleanupErr)
	}
	return errors.Join(cleanupErr, serverErr)
}

// facts describes fixed configuration for the portal's Settings page.
func facts(cfg config.Config, info ziti.ControllerInfo) [][2]string {
	signIn := "API session"
	if info.OIDC {
		signIn = "OIDC"
	}
	return [][2]string{
		{"public domain", cfg.PublicDomain},
		{"portal", cfg.AdminHost},
		{"controller", cfg.ControllerURL + " · " + info.Version},
		{"controller sign-in", signIn},
		{"state", cfg.StateDir},
		{"OpenZiti resources", cfg.ResourcePrefix + "*, tagged " + cfg.ManagedBy},
	}
}

func hostname(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.TrimSuffix(host, ".")
	}
	return strings.TrimSuffix(hostport, ".")
}
