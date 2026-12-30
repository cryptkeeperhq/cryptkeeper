package cmd

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
)

func init() {
	// wal commands
	walCmd := &cobra.Command{
		Use:   "wal",
		Short: "Inspect, verify, and export the Encrypted Hash-Chained WAL",
	}

	walCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show WAL LSN, storage mode, and recent audit entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/wal/status", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var st struct {
				Mode       string `json:"mode"`
				CurrentLSN uint64 `json:"current_lsn"`
				TotalBytes int64  `json:"total_bytes"`
				Recent     []struct {
					LSN       uint64 `json:"lsn"`
					Op        string `json:"op"`
					Resource  string `json:"resource"`
					Actor     string `json:"actor"`
					Timestamp string `json:"timestamp"`
					Hash      string `json:"hash"`
				} `json:"recent"`
			}
			if err := json.Unmarshal(raw, &st); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			fmt.Printf("Mode: %s  |  Head LSN: #%d  |  Size: %d bytes\n\n", st.Mode, st.CurrentLSN, st.TotalBytes)
			rows := make([][]string, 0, len(st.Recent))
			for _, e := range st.Recent {
				rows = append(rows, []string{
					"#" + strconv.FormatUint(e.LSN, 10),
					e.Op,
					e.Resource,
					e.Actor,
					shortDate(e.Timestamp),
					e.Hash,
				})
			}
			printTable([]string{"LSN", "ACTION", "RESOURCE", "ACTOR", "DATE", "HASH"}, rows)
			return nil
		},
	})

	walCmd.AddCommand(&cobra.Command{
		Use:   "anchor",
		Short: "Fetch the signed WAL head anchor (LSN + SHA-256 hash + HMAC) for external archiving",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/wal/anchor", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	var anchorLSN uint64
	var anchorHash string
	walVerifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify full CRC32 + SHA-256 + AEAD integrity and optional external head anchor (exits non-zero on failure)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var body interface{}
			if anchorLSN > 0 || anchorHash != "" {
				body = map[string]interface{}{
					"expected_min_lsn": anchorLSN,
					"expected_hash":    anchorHash,
				}
			}
			raw, err := doAPI("POST", "/wal/verify", body)
			if err != nil {
				return err
			}
			var res struct {
				Valid          bool   `json:"valid"`
				RecordsChecked uint64 `json:"records_checked"`
				LastLSN        uint64 `json:"last_lsn"`
				LastHash       string `json:"last_hash"`
				Error          string `json:"error"`
			}
			_ = json.Unmarshal(raw, &res)
			if wantsJSON() {
				printPrettyJSON(raw)
			} else if res.Valid {
				fmt.Printf("WAL VERIFIED: %d record(s) intact (head LSN #%d, hash %s)\n", res.RecordsChecked, res.LastLSN, res.LastHash)
			} else {
				fmt.Printf("WAL INTEGRITY FAILURE: %s\n", res.Error)
			}
			if !res.Valid {
				return fmt.Errorf("WAL integrity check failed: %s", res.Error)
			}
			return nil
		},
	}
	walVerifyCmd.Flags().Uint64Var(&anchorLSN, "anchor-lsn", 0, "Expected minimum anchored LSN (detects tail truncation)")
	walVerifyCmd.Flags().StringVar(&anchorHash, "anchor-hash", "", "Expected SHA-256 record hash at --anchor-lsn")
	walCmd.AddCommand(walVerifyCmd)

	var exportFormat string
	walExportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export WAL audit records for SIEM (ocsf, cef, or json)",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/wal/export?format="+exportFormat, nil)
			if err != nil {
				return err
			}
			fmt.Print(string(raw))
			return nil
		},
	}
	walExportCmd.Flags().StringVar(&exportFormat, "format", "ocsf", "Export format: ocsf, cef, or json")
	walCmd.AddCommand(walExportCmd)
	rootCmd.AddCommand(walCmd)

	// inventory commands (CMDB & CycloneDX CBOM)
	invCmd := &cobra.Command{
		Use:   "inventory",
		Short: "Export CMDB cryptographic asset inventory and CycloneDX 1.6 CBOM",
	}
	invCmd.AddCommand(&cobra.Command{
		Use:   "assets",
		Short: "Fetch normalized CMDB asset inventory",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/inventory/v1/assets", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	invCmd.AddCommand(&cobra.Command{
		Use:   "cbom",
		Short: "Export CycloneDX 1.6 Cryptography Bill of Materials (CBOM)",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/inventory/v1/cbom", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})
	rootCmd.AddCommand(invCmd)

	// cluster commands
	clusterCmd := &cobra.Command{
		Use:   "cluster",
		Short: "Inspect multi-node HA cluster topology and leader election",
	}
	clusterCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show active cluster nodes, leader, and heartbeats",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/cluster/status", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var st struct {
				Mode     string `json:"mode"`
				LeaderID string `json:"leader_id"`
				Nodes    []struct {
					ID       string `json:"id"`
					Hostname string `json:"hostname"`
					Role     string `json:"role"`
					Address  string `json:"address"`
					Status   string `json:"status"`
				} `json:"nodes"`
			}
			if err := json.Unmarshal(raw, &st); err != nil || len(st.Nodes) == 0 {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(st.Nodes))
			for _, n := range st.Nodes {
				rows = append(rows, []string{n.ID, n.Role, n.Address, n.Status})
			}
			printTable([]string{"NODE ID", "ROLE", "ADDRESS", "STATUS"}, rows)
			return nil
		},
	})
	rootCmd.AddCommand(clusterCmd)

	// kmip commands
	kmipCmd := &cobra.Command{
		Use:   "kmip",
		Short: "Inspect OASIS KMIP 1.2–2.1 mTLS server",
	}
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
}
