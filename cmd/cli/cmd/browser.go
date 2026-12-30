package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type browserLoginResult struct {
	Token    string
	Username string
	Method   string
}

func openBrowser(targetURL string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", targetURL).Start()
	case "linux":
		return exec.Command("xdg-open", targetURL).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
	default:
		return fmt.Errorf("unsupported OS %q", runtime.GOOS)
	}
}

const callbackSuccessHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CryptKeeper CLI Signed In</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 32px 36px; max-width: 420px; text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,.4); }
  h1 { font-size: 20px; margin: 0 0 8px; }
  p { font-size: 14px; color: #94a3b8; margin: 0; line-height: 1.5; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; background: rgba(16,185,129,.15); color: #34d399; font-size: 12px; font-weight: 600; margin-bottom: 14px; }
</style></head>
<body><div class="card"><div class="badge">CLI Authorized</div><h1>You're signed in to CryptKeeper CLI</h1><p>Your credentials have been saved locally. You can close this browser tab and return to your terminal.</p></div></body></html>`

func runBrowserLogin(baseURL string, timeout time.Duration) (*browserLoginResult, error) {
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return nil, err
	}
	expectedState := hex.EncodeToString(stateBytes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind localhost callback port: %w", err)
	}
	defer ln.Close()

	callbackURL := fmt.Sprintf("http://%s/callback", ln.Addr().String())
	loginURL := fmt.Sprintf("%s/#/login?cli_callback=%s&cli_state=%s",
		strings.TrimRight(baseURL, "/"),
		url.QueryEscape(callbackURL),
		url.QueryEscape(expectedState),
	)

	resCh := make(chan browserLoginResult, 1)
	errCh := make(chan error, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		var token, username, state, method string
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			token = r.FormValue("token")
			username = r.FormValue("username")
			state = r.FormValue("state")
			method = r.FormValue("method")
		} else {
			q := r.URL.Query()
			token = q.Get("token")
			username = q.Get("username")
			state = q.Get("state")
			method = q.Get("method")
		}
		if state != expectedState {
			http.Error(w, "Invalid state parameter", http.StatusBadRequest)
			return
		}
		if token == "" {
			http.Error(w, "Missing token", http.StatusBadRequest)
			return
		}
		if username == "" {
			username = "browser-user"
		}
		if method == "" {
			method = "browser"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(callbackSuccessHTML))

		select {
		case resCh <- browserLoginResult{Token: token, Username: username, Method: method}:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case errCh <- err:
			default:
			}
		}
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	fmt.Fprintf(os.Stderr, "Opening browser to sign in to %s...\n", baseURL)
	fmt.Fprintf(os.Stderr, "If the browser does not open automatically, visit:\n  %s\n\nWaiting for authentication...\n", loginURL)
	_ = openBrowser(loginURL)

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-resCh:
		return &res, nil
	case err := <-errCh:
		return nil, err
	case <-timer.C:
		return nil, fmt.Errorf("timed out waiting for browser authentication after %s", timeout)
	}
}
