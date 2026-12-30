package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate with CryptKeeper and manage saved CLI profiles",
	}

	var (
		username      string
		password      string
		passwordStdin bool
		noBrowser     bool
		tokenInput    string
		roleID        string
		secretID      string
	)

	loginCmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in via browser (SSO/OIDC or password), service token, or AppRole",
		Example: `  # Browser sign-in (works with SSO/OIDC & local accounts — recommended)
  cryptkeeper-cli auth login --url http://cryptkeeper.local

  # Headless username/password login
  cryptkeeper-cli auth login --url http://cryptkeeper.local -u admin

  # Service token login (CI/CD)
  cryptkeeper-cli auth login --url http://cryptkeeper.local --token ck_...

  # AppRole login (automation)
  cryptkeeper-cli auth login --url https://ck.corp.internal --role-id <id> --secret-id <secret>`,
		RunE: func(cmd *cobra.Command, args []string) error {
			store, _ := loadCredentialStore()
			profName := activeProfileName(store)
			existing := store.Profiles[profName]

			targetURL := flagURL
			if targetURL == "" {
				targetURL = os.Getenv("CRYPTKEEPER_URL")
			}
			if targetURL == "" {
				targetURL = existing.URL
			}
			if targetURL == "" {
				reader := bufio.NewReader(os.Stdin)
				fmt.Fprint(os.Stderr, "CryptKeeper URL [http://cryptkeeper.local]: ")
				line, _ := reader.ReadString('\n')
				targetURL = strings.TrimSpace(line)
				if targetURL == "" {
					targetURL = "http://cryptkeeper.local"
				}
			}
			targetURL = strings.TrimRight(targetURL, "/")

			cacert := flagCACert
			if cacert == "" {
				cacert = existing.CACert
			}
			insecure := flagInsecure || existing.Insecure

			var savedToken, savedUser, method string

			effectiveToken := tokenInput
			if effectiveToken == "" {
				effectiveToken = flagToken
			}

			switch {
			case effectiveToken != "":
				// Validate service token / JWT against the server before persisting
				if _, err := doAPIWith(targetURL, effectiveToken, cacert, insecure, "GET", "/cluster/status", nil); err != nil {
					return fmt.Errorf("token validation failed: %w", err)
				}
				savedToken = effectiveToken
				savedUser = "token"
				method = "token"

			case roleID != "" || secretID != "":
				if roleID == "" || secretID == "" {
					return fmt.Errorf("both --role-id and --secret-id are required for AppRole login")
				}
				raw, err := doAPIWith(targetURL, "", cacert, insecure, "POST", "/auth/role", map[string]string{
					"role_id":   roleID,
					"secret_id": secretID,
				})
				if err != nil {
					return err
				}
				var res struct {
					Token string `json:"token"`
				}
				if err := json.Unmarshal(raw, &res); err != nil || res.Token == "" {
					return fmt.Errorf("server did not return a token")
				}
				savedToken = res.Token
				savedUser = "approle:" + roleID
				method = "approle"

			case username != "" || password != "" || passwordStdin || noBrowser:
				if username == "" {
					reader := bufio.NewReader(os.Stdin)
					fmt.Fprint(os.Stderr, "Username [admin]: ")
					line, _ := reader.ReadString('\n')
					username = strings.TrimSpace(line)
					if username == "" {
						username = "admin"
					}
				}
				if passwordStdin {
					b, err := io.ReadAll(os.Stdin)
					if err != nil {
						return err
					}
					password = strings.TrimRight(string(b), "\r\n")
				} else if password == "" {
					p, err := readPasswordPrompt("Password: ")
					if err != nil {
						return err
					}
					password = p
				}
				raw, err := doAPIWith(targetURL, "", cacert, insecure, "POST", "/auth/user", map[string]string{
					"username": username,
					"password": password,
				})
				if err != nil {
					return err
				}
				var res struct {
					Token string `json:"token"`
				}
				if err := json.Unmarshal(raw, &res); err != nil || res.Token == "" {
					return fmt.Errorf("server did not return a token")
				}
				savedToken = res.Token
				savedUser = username
				method = "password"

			default:
				res, err := runBrowserLogin(targetURL, 3*time.Minute)
				if err != nil {
					return err
				}
				savedToken = res.Token
				savedUser = res.Username
				method = res.Method
			}

			store.ActiveProfile = profName
			store.Profiles[profName] = ProfileCredentials{
				URL:        targetURL,
				Token:      savedToken,
				Username:   savedUser,
				AuthMethod: method,
				Insecure:   insecure,
				CACert:     cacert,
				SavedAt:    time.Now().UTC().Format(time.RFC3339),
			}
			if err := saveCredentialStore(store); err != nil {
				return fmt.Errorf("save credentials: %w", err)
			}

			credPath, _ := credentialsPath()
			if wantsJSON() {
				out, _ := json.MarshalIndent(map[string]interface{}{
					"status":      "authenticated",
					"profile":     profName,
					"url":         targetURL,
					"identity":    savedUser,
					"auth_method": method,
					"credentials": credPath,
				}, "", "  ")
				fmt.Println(string(out))
				return nil
			}
			fmt.Printf("Signed in to %s as %s (profile: %s)\n", targetURL, savedUser, profName)
			fmt.Printf("Credentials saved to %s (mode 0600)\n", credPath)
			return nil
		},
	}
	loginCmd.Flags().StringVarP(&username, "username", "u", "", "Username (switches to headless password login)")
	loginCmd.Flags().StringVarP(&password, "password", "p", "", "Password (prefer browser login or --password-stdin)")
	loginCmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin")
	loginCmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Disable browser SSO flow and prompt for username/password in terminal")
	loginCmd.Flags().StringVar(&tokenInput, "token-value", "", "Authenticate with an existing service token (ck_...) or JWT")
	loginCmd.Flags().StringVar(&roleID, "role-id", "", "AppRole Role ID")
	loginCmd.Flags().StringVar(&secretID, "secret-id", "", "AppRole Secret ID")
	authCmd.AddCommand(loginCmd)

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show active profile, server URL, and verify authentication",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, _ := loadCredentialStore()
			profName := activeProfileName(store)
			prof := store.Profiles[profName]
			url, token, _, _ := resolvedSession()

			connected := false
			errMsg := ""
			if token != "" {
				if _, err := doAPI("GET", "/cluster/status", nil); err == nil {
					connected = true
				} else {
					errMsg = err.Error()
				}
			} else {
				errMsg = "not logged in"
			}

			if wantsJSON() {
				out, _ := json.MarshalIndent(map[string]interface{}{
					"profile":       profName,
					"url":           url,
					"identity":      prof.Username,
					"auth_method":   prof.AuthMethod,
					"token":         maskToken(token),
					"authenticated": connected,
					"error":         errMsg,
				}, "", "  ")
				fmt.Println(string(out))
				return nil
			}
			state := "authenticated"
			if !connected {
				state = "unauthenticated (" + errMsg + ")"
			}
			printTable(
				[]string{"FIELD", "VALUE"},
				[][]string{
					{"Profile", profName},
					{"Server URL", url},
					{"Identity", prof.Username},
					{"Auth Method", prof.AuthMethod},
					{"Token", maskToken(token)},
					{"Status", state},
				},
			)
			return nil
		},
	}
	authCmd.AddCommand(statusCmd)

	var logoutAll bool
	logoutCmd := &cobra.Command{
		Use:   "logout",
		Short: "Remove saved credentials for the active profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, _ := loadCredentialStore()
			if logoutAll {
				store.Profiles = map[string]ProfileCredentials{}
				store.ActiveProfile = ""
				if err := saveCredentialStore(store); err != nil {
					return err
				}
				fmt.Println("Logged out of all profiles.")
				return nil
			}
			profName := activeProfileName(store)
			delete(store.Profiles, profName)
			if store.ActiveProfile == profName {
				store.ActiveProfile = ""
			}
			if err := saveCredentialStore(store); err != nil {
				return err
			}
			fmt.Printf("Logged out of profile %q.\n", profName)
			return nil
		},
	}
	logoutCmd.Flags().BoolVar(&logoutAll, "all", false, "Clear all saved profiles")
	authCmd.AddCommand(logoutCmd)

	profilesCmd := &cobra.Command{
		Use:   "profiles",
		Short: "List saved CLI profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, _ := loadCredentialStore()
			active := activeProfileName(store)
			names := make([]string, 0, len(store.Profiles))
			for k := range store.Profiles {
				names = append(names, k)
			}
			sort.Strings(names)
			if wantsJSON() {
				out, _ := json.MarshalIndent(store, "", "  ")
				fmt.Println(string(out))
				return nil
			}
			rows := make([][]string, 0, len(names))
			for _, name := range names {
				p := store.Profiles[name]
				marker := ""
				if name == active {
					marker = "*"
				}
				rows = append(rows, []string{marker, name, p.URL, p.Username, p.AuthMethod, maskToken(p.Token)})
			}
			printTable([]string{"ACTIVE", "PROFILE", "URL", "IDENTITY", "METHOD", "TOKEN"}, rows)
			return nil
		},
	}
	authCmd.AddCommand(profilesCmd)

	rootCmd.AddCommand(authCmd)
}
