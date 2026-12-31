package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
)

func init() {
	var runPaths []string
	var uppercase bool

	runCmd := &cobra.Command{
		Use:   "run --path <namespace> [--path <ns2>] -- <command> [args...]",
		Short: "Inject decrypted secrets into a child process's environment (never written to disk)",
		Long: `Fetches decrypted secrets from one or more CryptKeeper KV namespaces via
GET /api/secrets/bundle and launches the target command with those secrets
injected purely in memory into the child process environment.

Example:
  cryptkeeper-cli run --path /projects/payments -- ./payments-api
  cryptkeeper-cli run --path /projects/app --uppercase -- npm start`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(runPaths) == 0 {
				return errors.New("at least one --path namespace is required")
			}
			envMap := make(map[string]string)
			for _, kv := range os.Environ() {
				if idx := strings.IndexByte(kv, '='); idx > 0 {
					k := kv[:idx]
					// Scrub CryptKeeper auth tokens from child process environment
					if k == "CRYPTKEEPER_TOKEN" || k == "CK_TOKEN" {
						continue
					}
					envMap[k] = kv[idx+1:]
				}
			}
			for _, ns := range runPaths {
				raw, err := doAPI("GET", "/secrets/bundle?path="+url.QueryEscape(ns), nil)
				if err != nil {
					return fmt.Errorf("fetch secrets from %s: %w", ns, err)
				}
				var kv map[string]string
				if err := json.Unmarshal(raw, &kv); err != nil {
					return fmt.Errorf("decode bundle from %s: %w", ns, err)
				}
				for k, v := range kv {
					envKey := k
					if uppercase {
						envKey = strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(k, "-", "_"), ".", "_"))
					}
					if strings.ContainsAny(envKey, "=\x00") || envKey == "" {
						return fmt.Errorf("invalid environment variable name %q", envKey)
					}
					envMap[envKey] = v
				}
			}
			env := make([]string, 0, len(envMap))
			for k, v := range envMap {
				env = append(env, k+"="+v)
			}

			child := exec.Command(args[0], args[1:]...)
			child.Env = env
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			if err := child.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					os.Exit(exitErr.ExitCode())
				}
				return err
			}
			return nil
		},
	}
	runCmd.Flags().StringArrayVar(&runPaths, "path", nil, "Secret namespace path to inject (repeatable)")
	runCmd.Flags().BoolVar(&uppercase, "uppercase", false, "Convert secret keys to UPPER_SNAKE_CASE environment variables")
	rootCmd.AddCommand(runCmd)
}
