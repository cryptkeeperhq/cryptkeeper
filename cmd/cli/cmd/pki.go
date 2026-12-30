package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

func init() {
	pkiCmd := &cobra.Command{
		Use:   "pki",
		Short: "Manage Offline-Root Intermediate CAs, issue/revoke certificates, and fetch CRLs",
	}

	// pki intermediates
	interCmd := &cobra.Command{
		Use:     "intermediates",
		Aliases: []string{"subca", "ca"},
		Short:   "Manage Intermediate / Subordinate CAs",
	}

	interCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List stored Intermediate CAs",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/pki/v2/intermediates", nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var cas []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Status     string `json:"status"`
				Algorithm  string `json:"algorithm"`
				CommonName string `json:"common_name"`
				NotAfter   string `json:"not_after"`
			}
			if err := json.Unmarshal(raw, &cas); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(cas))
			for _, ca := range cas {
				rows = append(rows, []string{ca.Name, ca.Status, ca.Algorithm, ca.CommonName, shortDate(ca.NotAfter), ca.ID})
			}
			printTable([]string{"NAME", "STATUS", "ALGORITHM", "COMMON NAME", "EXPIRES", "ID"}, rows)
			return nil
		},
	})

	var devName, devCN, devOrg string
	devCmd := &cobra.Command{
		Use:   "dev",
		Short: "Create a quick dev Intermediate CA (signed by ephemeral external Root CA)",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/pki/v2/intermediates/dev", map[string]string{
				"name":         devName,
				"common_name":  devCN,
				"organization": devOrg,
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	devCmd.Flags().StringVar(&devName, "name", "", "Sub-CA name")
	devCmd.Flags().StringVar(&devCN, "cn", "CryptKeeper Dev Intermediate CA", "Common Name")
	devCmd.Flags().StringVar(&devOrg, "org", "CryptKeeper", "Organization")
	interCmd.AddCommand(devCmd)

	var csrName, csrCN, csrOrg, csrAlg string
	csrCmd := &cobra.Command{
		Use:   "csr",
		Short: "Generate an Intermediate CA private key & PKCS#10 CSR for offline Root CA signing",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/pki/v2/intermediates/csr", map[string]string{
				"name":         csrName,
				"common_name":  csrCN,
				"organization": csrOrg,
				"algorithm":    csrAlg,
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	csrCmd.Flags().StringVar(&csrName, "name", "", "Sub-CA name")
	csrCmd.Flags().StringVar(&csrCN, "cn", "", "Common Name")
	csrCmd.Flags().StringVar(&csrOrg, "org", "CryptKeeper", "Organization")
	csrCmd.Flags().StringVar(&csrAlg, "alg", "ECDSA-P256", "Key algorithm (ECDSA-P256, ECDSA-P384, RSA-4096, Ed25519)")
	_ = csrCmd.MarkFlagRequired("name")
	_ = csrCmd.MarkFlagRequired("cn")
	interCmd.AddCommand(csrCmd)

	var actCertFile, actChainFile string
	actCmd := &cobra.Command{
		Use:   "activate <subca-id>",
		Short: "Activate a pending Intermediate CA by uploading its externally signed certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			certPEM, err := os.ReadFile(actCertFile)
			if err != nil {
				return err
			}
			var chainPEM []byte
			if actChainFile != "" {
				chainPEM, err = os.ReadFile(actChainFile)
				if err != nil {
					return err
				}
			}
			raw, err := doAPI("POST", "/pki/v2/intermediates/"+args[0]+"/activate", map[string]string{
				"certificate_pem": string(certPEM),
				"chain_pem":       string(chainPEM),
			})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	actCmd.Flags().StringVar(&actCertFile, "cert-file", "", "Path to signed Intermediate CA certificate PEM")
	actCmd.Flags().StringVar(&actChainFile, "chain-file", "", "Optional path to Root CA chain PEM")
	_ = actCmd.MarkFlagRequired("cert-file")
	interCmd.AddCommand(actCmd)

	interCmd.AddCommand(&cobra.Command{
		Use:   "disable <subca-id>",
		Short: "Disable an Intermediate CA (excludes from issuance and KMIP mTLS)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("PUT", "/pki/v2/intermediates/"+args[0]+"/status", map[string]string{"status": "disabled"})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	interCmd.AddCommand(&cobra.Command{
		Use:   "enable <subca-id>",
		Short: "Re-enable a disabled Intermediate CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("PUT", "/pki/v2/intermediates/"+args[0]+"/status", map[string]string{"status": "active"})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	interCmd.AddCommand(&cobra.Command{
		Use:   "delete <subca-id>",
		Short: "Permanently delete an Intermediate CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("DELETE", "/pki/v2/intermediates/"+args[0], nil)
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	})

	interCmd.AddCommand(&cobra.Command{
		Use:   "chain <subca-id>",
		Short: "Print the full CA certificate chain PEM for an Intermediate CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/pki/v2/intermediates/"+args[0]+"/chain", nil)
			if err != nil {
				return err
			}
			fmt.Print(string(raw))
			return nil
		},
	})

	interCmd.AddCommand(&cobra.Command{
		Use:   "crl <subca-id>",
		Short: "Fetch signed X.509 v2 CRL PEM for an Intermediate CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("GET", "/pki/v2/intermediates/"+args[0]+"/crl", nil)
			if err != nil {
				return err
			}
			fmt.Print(string(raw))
			return nil
		},
	})

	pkiCmd.AddCommand(interCmd)

	// pki certs
	certsCmd := &cobra.Command{
		Use:   "certs",
		Short: "List, issue, and revoke end-entity X.509 certificates",
	}

	var listSubCA string
	certsListCmd := &cobra.Command{
		Use:   "list",
		Short: "List issued certificates",
		RunE: func(cmd *cobra.Command, args []string) error {
			q := "/pki/v2/certificates"
			if listSubCA != "" {
				q += "?intermediate_id=" + listSubCA
			}
			raw, err := doAPI("GET", q, nil)
			if err != nil {
				return err
			}
			if wantsJSON() {
				printPrettyJSON(raw)
				return nil
			}
			var certs []struct {
				ID               string `json:"id"`
				CommonName       string `json:"common_name"`
				Profile          string `json:"profile"`
				Algorithm        string `json:"algorithm"`
				IntermediateName string `json:"intermediate_name"`
				Revoked          bool   `json:"revoked"`
				NotAfter         string `json:"not_after"`
				SerialNumber     string `json:"serial_number"`
			}
			if err := json.Unmarshal(raw, &certs); err != nil {
				printPrettyJSON(raw)
				return nil
			}
			rows := make([][]string, 0, len(certs))
			for _, c := range certs {
				st := "valid"
				if c.Revoked {
					st = "revoked"
				}
				rows = append(rows, []string{c.CommonName, c.Profile, c.Algorithm, c.IntermediateName, st, shortDate(c.NotAfter), c.ID})
			}
			printTable([]string{"COMMON NAME", "PROFILE", "ALGORITHM", "ISSUER", "STATUS", "EXPIRES", "ID"}, rows)
			return nil
		},
	}
	certsListCmd.Flags().StringVar(&listSubCA, "subca", "", "Filter by Intermediate CA ID")
	certsCmd.AddCommand(certsListCmd)

	var pkiSubID, pkiProfile, pkiCN, pkiDNS, pkiAlg, pkiOutDir string
	var pkiTTL int
	issueCmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a certificate from an active Intermediate CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			var dns []string
			if pkiDNS != "" {
				for _, d := range strings.Split(pkiDNS, ",") {
					if s := strings.TrimSpace(d); s != "" {
						dns = append(dns, s)
					}
				}
			}
			raw, err := doAPI("POST", "/pki/v2/certificates/issue", map[string]interface{}{
				"intermediate_id": pkiSubID,
				"profile":         pkiProfile,
				"common_name":     pkiCN,
				"dns_names":       dns,
				"ttl_days":        pkiTTL,
				"algorithm":       pkiAlg,
			})
			if err != nil {
				return err
			}
			if pkiOutDir != "" {
				var bundle struct {
					Certificate struct {
						CertificatePEM string `json:"certificate_pem"`
					} `json:"certificate"`
					PrivateKeyPEM string `json:"private_key_pem"`
					CAChainPEM    string `json:"ca_chain_pem"`
				}
				if err := json.Unmarshal(raw, &bundle); err != nil {
					return err
				}
				if err := os.MkdirAll(pkiOutDir, 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(pkiOutDir, "cert.pem"), []byte(bundle.Certificate.CertificatePEM+"\n"), 0o644); err != nil {
					return err
				}
				if bundle.PrivateKeyPEM != "" {
					if err := os.WriteFile(filepath.Join(pkiOutDir, "key.pem"), []byte(bundle.PrivateKeyPEM+"\n"), 0o600); err != nil {
						return err
					}
				}
				if err := os.WriteFile(filepath.Join(pkiOutDir, "ca.pem"), []byte(bundle.CAChainPEM+"\n"), 0o644); err != nil {
					return err
				}
				fmt.Printf("Wrote cert.pem, key.pem (0600), and ca.pem to %s\n", pkiOutDir)
				return nil
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	issueCmd.Flags().StringVar(&pkiSubID, "subca", "", "Intermediate CA ID or name")
	issueCmd.Flags().StringVar(&pkiProfile, "profile", "kmip-client", "Profile (kmip-client, mtls-access, tls-server, code-signing)")
	issueCmd.Flags().StringVar(&pkiCN, "cn", "", "Common Name")
	issueCmd.Flags().StringVar(&pkiDNS, "dns", "", "Comma-separated DNS SANs")
	issueCmd.Flags().IntVar(&pkiTTL, "ttl", 365, "TTL in days")
	issueCmd.Flags().StringVar(&pkiAlg, "alg", "ECDSA-P256", "Algorithm (ECDSA-P256, ECDSA-P384, RSA-2048, Ed25519, ECDSA-P256+ML-DSA-65)")
	issueCmd.Flags().StringVar(&pkiOutDir, "out-dir", "", "Write cert.pem, key.pem (0600), and ca.pem directly to this directory")
	_ = issueCmd.MarkFlagRequired("subca")
	_ = issueCmd.MarkFlagRequired("cn")
	certsCmd.AddCommand(issueCmd)

	var revokeReason string
	revokeCmd := &cobra.Command{
		Use:   "revoke <cert-id>",
		Short: "Revoke an issued certificate and add it to the Sub-CA CRL",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := doAPI("POST", "/pki/v2/certificates/"+args[0]+"/revoke", map[string]string{"reason": revokeReason})
			if err != nil {
				return err
			}
			printPrettyJSON(raw)
			return nil
		},
	}
	revokeCmd.Flags().StringVar(&revokeReason, "reason", "cessationOfOperation", "RFC 5280 revocation reason")
	certsCmd.AddCommand(revokeCmd)

	pkiCmd.AddCommand(certsCmd)
	rootCmd.AddCommand(pkiCmd)
}
