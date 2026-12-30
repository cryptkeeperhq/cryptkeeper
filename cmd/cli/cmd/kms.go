package cmd

import (
	"encoding/json"
	"strconv"

	"github.com/spf13/cobra"
)

func init() {
	kmsCmd := &cobra.Command{
		Use:   "kms",
		Short: "Manage Classical & Post-Quantum (PQC) keys, Cloud CMKs, and crypto operations",
	}

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all managed cryptographic keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kms/keys", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var keys []struct {
				ID             string `json:"id"`
				Name           string `json:"name"`
				Algorithm      string `json:"algorithm"`
				BackendID      string `json:"backend_id"`
				CurrentVersion int    `json:"current_version"`
				State          string `json:"state"`
				IsPQC          bool   `json:"is_pqc"`
				ExternalKeyURI string `json:"external_ref"`
			}
			if err := json.Unmarshal(raw, &keys); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(keys))
			for _, k := range keys {
				pqc := "no"
				if k.IsPQC {
					pqc = "yes"
				}
				rows = append(rows, []string{
					k.Name,
					k.Algorithm,
					k.BackendID,
					"v" + strconv.Itoa(k.CurrentVersion),
					k.State,
					pqc,
					k.ID,
				})
			}
			printTable([]string{"NAME", "ALGORITHM", "BACKEND", "VERSION", "STATE", "PQC", "ID"}, rows)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "get <key-id-or-name>",
		Short: "Inspect a managed key's metadata, versions, and external Cloud CMK ARN/URL",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kms/keys/"+args[0], nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	var keyName, keyAlg, keyBackend, keyDesc, keyProvMode string
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new classical, PQC, or Cloud CMK key",
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]interface{}{
				"name":        keyName,
				"algorithm":   keyAlg,
				"backend_id":  keyBackend,
				"description": keyDesc,
			}
			if keyProvMode != "" {
				body["key_mode"] = keyProvMode
			}
			raw, err := doAPI("POST", "/kms/keys", body)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var k struct {
				ID             string `json:"id"`
				Name           string `json:"name"`
				Algorithm      string `json:"algorithm"`
				BackendID      string `json:"backend_id"`
				State          string `json:"state"`
				ExternalKeyURI string `json:"external_ref"`
			}
			if err := json.Unmarshal(raw, &k); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := [][]string{
				{"Name", k.Name},
				{"ID", k.ID},
				{"Algorithm", k.Algorithm},
				{"Backend", k.BackendID},
				{"State", k.State},
			}
			if k.ExternalKeyURI != "" {
				rows = append(rows, []string{"Cloud CMK URI", k.ExternalKeyURI})
			}
			printTable([]string{"FIELD", "VALUE"}, rows)
			return nil
		},
	}
	createCmd.Flags().StringVar(&keyName, "name", "", "Key name")
	createCmd.Flags().StringVar(&keyAlg, "alg", "ML-KEM-768", "Algorithm (ML-KEM-768, ML-DSA-65, X25519-ML-KEM-768, AES-256-GCM, ECDSA-P256, RSA-2048, ...)")
	createCmd.Flags().StringVar(&keyBackend, "backend", "postgres", "Target storage/cloud backend ID")
	createCmd.Flags().StringVar(&keyDesc, "description", "", "Optional key description")
	createCmd.Flags().StringVar(&keyProvMode, "mode", "", "Cloud CMK provisioning mode (cloud-native or cloud-byok)")
	_ = createCmd.MarkFlagRequired("name")
	kmsCmd.AddCommand(createCmd)

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "rotate <key-id-or-name>",
		Short: "Rotate a managed key to a new cryptographic version",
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
		Use:   "state <key-id-or-name> <active|deactivated|destroyed>",
		Short: "Transition a key's lifecycle state",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("PUT", "/kms/keys/"+args[0]+"/state", map[string]string{"state": args[1]})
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
		Use:   "verify <key-id-or-name> <message> <signature>",
		Short: "Verify a signature against a managed key",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/verify", map[string]string{
				"message":       args[1],
				"signature_b64": args[2],
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "encapsulate <key-id-or-name>",
		Short: "Run ML-KEM / Hybrid KEM encapsulation to derive a shared secret and ciphertext",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/encapsulate", nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "decapsulate <key-id-or-name> <ciphertext>",
		Short: "Decapsulate an ML-KEM / Hybrid KEM ciphertext to recover the shared secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/kms/keys/"+args[0]+"/decapsulate", map[string]string{"ciphertext_b64": args[1]})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	kmsCmd.AddCommand(&cobra.Command{
		Use:   "backends",
		Short: "List configured key storage & cloud KMS backends",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/kms/backends", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var list []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				Type        string `json:"type"`
				Description string `json:"description"`
			}
			if err := json.Unmarshal(raw, &list); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(list))
			for _, b := range list {
				rows = append(rows, []string{b.Name, b.Type, b.ID, b.Description})
			}
			printTable([]string{"NAME", "TYPE", "ID", "DESCRIPTION"}, rows)
			return nil
		},
	})

	rootCmd.AddCommand(kmsCmd)
}
