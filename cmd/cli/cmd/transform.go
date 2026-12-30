package cmd

import (
	"encoding/json"

	"github.com/spf13/cobra"
)

func init() {
	trCmd := &cobra.Command{
		Use:   "transform",
		Short: "NIST FF1 FPE, Masking, Tokenization, Blind Index, and LLM PII Guard",
	}

	trCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured transformations",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/transform/transformations", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var items []struct {
				Name       string `json:"name"`
				Type       string `json:"type"`
				Template   string `json:"template"`
				KeyID      string `json:"key_id"`
				TweakSrc   string `json:"tweak_source"`
			}
			if err := json.Unmarshal(raw, &items); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(items))
			for _, t := range items {
				rows = append(rows, []string{t.Name, t.Type, t.Template, t.KeyID})
			}
			printTable([]string{"NAME", "TYPE", "TEMPLATE", "KEY"}, rows)
			return nil
		},
	})

	trCmd.AddCommand(&cobra.Command{
		Use:   "encode <transformation> <value>",
		Short: "Encode / encrypt / mask / tokenize a value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/transform/encode", map[string]string{
				"transformation": args[0],
				"value":          args[1],
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	trCmd.AddCommand(&cobra.Command{
		Use:   "decode <transformation> <value>",
		Short: "Decode / reverse a transformed value",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/transform/decode", map[string]string{
				"transformation": args[0],
				"value":          args[1],
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	trCmd.AddCommand(&cobra.Command{
		Use:   "redact <text>",
		Short: "Redact PII (SSN, credit cards, emails, phones) from text for LLM prompts",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/transform/redact", map[string]string{"text": args[0]})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	rootCmd.AddCommand(trCmd)
}
