package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/spf13/cobra"
)

func init() {
	secretsCmd := &cobra.Command{
		Use:     "secrets",
		Aliases: []string{"kv"},
		Short:   "Manage versioned KV secrets and namespaces",
	}

	secretsCmd.AddCommand(&cobra.Command{
		Use:   "paths",
		Short: "List all secret namespaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/paths", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var paths []struct {
				ID         string `json:"id"`
				Path       string `json:"path"`
				EngineType string `json:"engine_type"`
			}
			if err := json.Unmarshal(raw, &paths); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(paths))
			for _, p := range paths {
				rows = append(rows, []string{p.Path, p.EngineType, p.ID})
			}
			printTable([]string{"PATH", "ENGINE", "ID"}, rows)
			return nil
		},
	})

	nsCmd := &cobra.Command{
		Use:     "namespace",
		Aliases: []string{"ns"},
		Short:   "Manage secret namespaces (paths)",
	}
	nsCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all secret namespaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/paths", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var paths []struct {
				ID         string `json:"id"`
				Path       string `json:"path"`
				EngineType string `json:"engine_type"`
			}
			if err := json.Unmarshal(raw, &paths); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(paths))
			for _, p := range paths {
				rows = append(rows, []string{p.Path, p.EngineType, p.ID})
			}
			printTable([]string{"PATH", "ENGINE", "ID"}, rows)
			return nil
		},
	})
	nsCmd.AddCommand(&cobra.Command{
		Use:   "create <namespace-path>",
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
	secretsCmd.AddCommand(nsCmd)

	mknsLegacy := &cobra.Command{
		Use:    "mkns <namespace-path>",
		Short:  "Create a new KV secret namespace (alias for `secrets namespace create`)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/paths", map[string]string{"path": args[0], "engine_type": "kv"})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	secretsCmd.AddCommand(mknsLegacy)

	secretsCmd.AddCommand(&cobra.Command{
		Use:   "list <namespace-path>",
		Short: "List all secrets in a namespace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/secrets?path="+url.QueryEscape(args[0]), nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var items []struct {
				Key       string `json:"key"`
				Version   int    `json:"version"`
				UpdatedAt string `json:"updated_at"`
			}
			if err := json.Unmarshal(raw, &items); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(items))
			for _, s := range items {
				rows = append(rows, []string{s.Key, "v" + strconv.Itoa(s.Version), shortDate(s.UpdatedAt)})
			}
			printTable([]string{"KEY", "VERSION", "UPDATED"}, rows)
			return nil
		},
	})

	var rawValue bool
	getCmd := &cobra.Command{
		Use:   "get <namespace-path> <key>",
		Short: "Read and decrypt a secret value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", fmt.Sprintf("/secrets/version?path=%s&key=%s", url.QueryEscape(args[0]), url.QueryEscape(args[1])), nil)
			if err != nil {
				return err
			}
			if rawValue {
				var s struct {
					Value string `json:"value"`
				}
				if err := json.Unmarshal(raw, &s); err == nil {
					fmt.Println(s.Value)
					return nil
				}
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	getCmd.Flags().BoolVar(&rawValue, "raw", false, "Print only the decrypted secret value (ideal for shell piping)")
	secretsCmd.AddCommand(getCmd)

	secretsCmd.AddCommand(&cobra.Command{
		Use:   "put <namespace-path> <key> <value>",
		Short: "Create or update a secret in a namespace",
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
				return fmt.Errorf("namespace %q not found (create it with `cryptkeeper-cli secrets namespace create %s`)", args[0], args[0])
			}
			raw, err := doAPI("POST", "/secrets?path="+url.QueryEscape(args[0]), map[string]string{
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

	secretsCmd.AddCommand(&cobra.Command{
		Use:   "delete <namespace-path> <key> [version]",
		Short: "Delete a secret from a namespace",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ver := "1"
			if len(args) == 3 {
				ver = args[2]
			} else if cur, err := doAPI("GET", fmt.Sprintf("/secrets/version?path=%s&key=%s", url.QueryEscape(args[0]), url.QueryEscape(args[1])), nil); err == nil {
				var s struct {
					Version int `json:"version"`
				}
				if json.Unmarshal(cur, &s) == nil && s.Version > 0 {
					ver = strconv.Itoa(s.Version)
				}
			}
			raw, err := doAPI("DELETE", fmt.Sprintf("/secrets/delete?path=%s&key=%s&version=%s", url.QueryEscape(args[0]), url.QueryEscape(args[1]), url.QueryEscape(ver)), nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	rootCmd.AddCommand(secretsCmd)
}
