package cmd

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func apiBaseURL() string {
	u := os.Getenv("CRYPTKEEPER_URL")
	if u == "" {
		u = viper.GetString("url")
	}
	if u == "" {
		u = "https://localhost:8000"
	}
	return strings.TrimRight(u, "/")
}

func apiToken() string {
	if t := os.Getenv("CRYPTKEEPER_TOKEN"); t != "" {
		return t
	}
	return viper.GetString("token")
}

func cliHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // local dev self-signed cert support
		},
	}
}

func doAPI(method, path string, body interface{}) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, apiBaseURL()+"/api"+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := apiToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := cliHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func printPrettyJSON(raw []byte) {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		fmt.Println(string(raw))
		return
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

func init() {
	// auth login
	authCmd := &cobra.Command{Use: "auth", Short: "Authenticate with CryptKeeper (user/password or API token)"}
	var authUser, authPass string
	authLoginCmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in with username & password and store token in cryptkeeper.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/auth/user", map[string]string{
				"username": authUser,
				"password": authPass,
			})
			if err != nil {
				return err
			}
			var res map[string]interface{}
			_ = json.Unmarshal(raw, &res)
			tok, _ := res["token"].(string)
			viper.Set("url", apiBaseURL())
			viper.Set("token", tok)
			_ = viper.WriteConfigAs("cryptkeeper.yaml")
			fmt.Printf("Signed in as %s. Token saved to cryptkeeper.yaml\n", authUser)
			fmt.Printf("export CRYPTKEEPER_TOKEN=%s\n", tok)
			return nil
		},
	}
	authLoginCmd.Flags().StringVarP(&authUser, "username", "u", "admin", "Username")
	authLoginCmd.Flags().StringVarP(&authPass, "password", "p", "", "Password")
	_ = authLoginCmd.MarkFlagRequired("password")
	authCmd.AddCommand(authLoginCmd)
	rootCmd.AddCommand(authCmd)

	// kms commands
	kmsCmd := &cobra.Command{Use: "kms", Short: "Manage Classical & Post-Quantum (PQC) keys and storage backends"}

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all managed keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kms/keys", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	var keyName, keyAlg, keyBackend string
	kmsCreateCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new classical or PQC key (e.g. ML-KEM-768, ML-DSA-65, X25519-ML-KEM-768, AES-256-GCM)",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys", map[string]string{
				"name":       keyName,
				"algorithm":  keyAlg,
				"backend_id": keyBackend,
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	kmsCreateCmd.Flags().StringVar(&keyName, "name", "", "Key name")
	kmsCreateCmd.Flags().StringVar(&keyAlg, "alg", "ML-KEM-768", "Algorithm (ML-KEM-768, ML-DSA-65, X25519-ML-KEM-768, AES-256-GCM, etc.)")
	kmsCreateCmd.Flags().StringVar(&keyBackend, "backend", "postgres", "Storage backend ID (postgres, memory, or custom)")
	_ = kmsCreateCmd.MarkFlagRequired("name")
	kmsCmd.AddCommand(kmsCreateCmd)

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "rotate <key-id-or-name>",
		Short: "Rotate a managed key to a new version",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/rotate", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "encrypt <key-id-or-name> <plaintext>",
		Short: "Encrypt plaintext using a managed key",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/encrypt", map[string]string{"plaintext": args[1]})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "decrypt <key-id-or-name> <ciphertext>",
		Short: "Decrypt versioned ciphertext using a managed key",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/decrypt", map[string]string{"ciphertext": args[1]})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "sign <key-id-or-name> <message>",
		Short: "Sign a message (ML-DSA-65/87, Ed25519, ECDSA, RSA, HMAC)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/sign", map[string]string{"message": args[1]})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "backends",
		Short: "List configured key storage backends",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kms/backends", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(kmsCmd)

	// pki commands
	pkiCmd := &cobra.Command{Use: "pki", Short: "Manage Intermediate CAs, issue certificates, and fetch CRLs"}
	pkiCmd.AddCommand(&cobra.Command{
		Use:   "intermediates",
		Short: "List stored Intermediate CAs",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/pki/v2/intermediates", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	var pkiSubID, pkiProfile, pkiCN string
	var pkiTTL int
	pkiIssueCmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a certificate from an active Intermediate CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/pki/v2/certificates/issue", map[string]interface{}{
				"intermediate_id": pkiSubID,
				"profile":         pkiProfile,
				"common_name":     pkiCN,
				"ttl_days":        pkiTTL,
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	pkiIssueCmd.Flags().StringVar(&pkiSubID, "subca", "", "Intermediate CA ID or name")
	pkiIssueCmd.Flags().StringVar(&pkiProfile, "profile", "kmip-client", "Profile (kmip-client, mtls-access, tls-server, code-signing)")
	pkiIssueCmd.Flags().StringVar(&pkiCN, "cn", "", "Common Name")
	pkiIssueCmd.Flags().IntVar(&pkiTTL, "ttl", 365, "TTL in days")
	_ = pkiIssueCmd.MarkFlagRequired("subca")
	_ = pkiIssueCmd.MarkFlagRequired("cn")
	pkiCmd.AddCommand(pkiIssueCmd)

	pkiCmd.AddCommand(&cobra.Command{
		Use:   "crl <subca-id>",
		Short: "Fetch signed X.509 v2 CRL PEM for an Intermediate CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/pki/v2/intermediates/"+args[0]+"/crl", nil)
			if err != nil {
				return err
			}
			fmt.Println(string(raw))
			return nil
		},
	})
	rootCmd.AddCommand(pkiCmd)

	// kmip commands
	kmipCmd := &cobra.Command{Use: "kmip", Short: "Inspect OASIS KMIP 1.4/2.1 server"}
	kmipCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show live KMIP server status and recent operations",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kmip/status", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(kmipCmd)

	// kv (v2 secrets CRUD)
	kvCmd := &cobra.Command{Use: "kv", Short: "CRUD versioned KV secrets and namespaces"}
	kvCmd.AddCommand(&cobra.Command{
		Use:   "paths",
		Short: "List all secret namespaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/paths", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	kvCmd.AddCommand(&cobra.Command{
		Use:   "mkns <namespace-path>",
		Short: "Create a new KV secret namespace (e.g. /projects/payments)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/paths", map[string]string{"path": args[0], "engine_type": "kv"})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	kvCmd.AddCommand(&cobra.Command{
		Use:   "list <namespace-path>",
		Short: "List all secrets in a namespace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/secrets?path="+args[0], nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	kvCmd.AddCommand(&cobra.Command{
		Use:   "put <namespace-path> <key> <value>",
		Short: "Create or update a secret. JSON objects/arrays are stored as multi-value secrets.",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			pathsRaw, err := doAPI("GET", "/paths", nil)
			if err != nil {
				return err
			}
			var paths []struct {
				ID   string `json:"id"`
				Path string `json:"path"`
			}
			_ = json.Unmarshal(pathsRaw, &paths)
			pathID := ""
			for _, p := range paths {
				if p.Path == args[0] {
					pathID = p.ID
					break
				}
			}
			if pathID == "" {
				return fmt.Errorf("namespace %q not found", args[0])
			}
			raw, err := doAPI("POST", "/secrets?path="+args[0], map[string]string{
				"path_id": pathID,
				"key":     args[1],
				"value":   args[2],
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	kvCmd.AddCommand(&cobra.Command{
		Use:   "get <namespace-path> <key>",
		Short: "Read and decrypt a secret value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", fmt.Sprintf("/secrets/version?path=%s&key=%s", args[0], args[1]), nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	kvCmd.AddCommand(&cobra.Command{
		Use:   "delete <namespace-path> <key> [version]",
		Short: "Delete a secret from a namespace",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ver := "1"
			if len(args) == 3 {
				ver = args[2]
			} else if cur, err := doAPI("GET", fmt.Sprintf("/secrets/version?path=%s&key=%s", args[0], args[1]), nil); err == nil {
				var s struct {
					Version int `json:"version"`
				}
				if json.Unmarshal(cur, &s) == nil && s.Version > 0 {
					ver = fmt.Sprintf("%d", s.Version)
				}
			}
			raw, err := doAPI("DELETE", fmt.Sprintf("/secrets/delete?path=%s&key=%s&version=%s", args[0], args[1], ver), nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(kvCmd)

	// cluster commands
	clusterCmd := &cobra.Command{Use: "cluster", Short: "Inspect multi-node HA cluster topology and leader election"}
	clusterCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show active nodes, leader, and heartbeats",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/cluster/status", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(clusterCmd)

	// wal commands
	walCmd := &cobra.Command{Use: "wal", Short: "Inspect and verify the Encrypted Write-Ahead Log"}
	walCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show WAL LSN, segments, and hash chain tip",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/wal/status", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	walCmd.AddCommand(&cobra.Command{
		Use:   "verify",
		Short: "Run full CRC32 + SHA-256 hash chain + AEAD integrity verification on WAL",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/wal/verify", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(walCmd)
}
