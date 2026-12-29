package transform

import (
	"strings"
	"testing"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func TestTransformEngineV2AllModes(t *testing.T) {
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("tr-test")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	defer w.Close()

	kmsSvc, err := kms.NewService(kms.NewMemoryStore(), w, kms.DeriveBarrierKey([]byte("tr-test")))
	if err != nil {
		t.Fatalf("kms.NewService: %v", err)
	}

	key, err := kmsSvc.CreateKey(kms.CreateKeyRequest{
		Name:      "pii-master-key",
		Algorithm: kms.AlgAES256GCM,
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	store := NewMemoryStore()
	svc := NewService(store, kmsSvc, w)

	// 1. NIST FF1 Default + Per-Record Tweak Isolation
	ccTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "cc-ff1",
		Type:     TypeFPE,
		KeyID:    key.ID,
		Template: "credit-card",
	})
	if err != nil {
		t.Fatalf("CreateTransformation(ff1): %v", err)
	}
	if ccTrans.Algorithm != AlgFF1 {
		t.Fatalf("expected default FPE algorithm %q, got %q", AlgFF1, ccTrans.Algorithm)
	}
	origCC := "4532-0151-1283-0366"
	encA, err := svc.EncodeWithTweak(ccTrans.ID, origCC, "tenant-a")
	if err != nil {
		t.Fatalf("Encode FF1 tenant-a: %v", err)
	}
	encB, err := svc.EncodeWithTweak(ccTrans.ID, origCC, "tenant-b")
	if err != nil {
		t.Fatalf("Encode FF1 tenant-b: %v", err)
	}
	if encA == origCC || encA == encB || len(encA) != len(origCC) || encA[4] != '-' {
		t.Fatalf("FF1 format or tweak isolation failed: orig=%s encA=%s encB=%s", origCC, encA, encB)
	}
	decA, err := svc.DecodeWithTweak(ccTrans.ID, encA, "tenant-a")
	if err != nil || decA != origCC {
		t.Fatalf("Decode FF1 mismatch: got=%s want=%s err=%v", decA, origCC, err)
	}

	// 1b. PCI-DSS BIN (first 6) + Last 4 Preservation with FF1
	binTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "cc-pci-bin",
		Type:     TypeFPE,
		KeyID:    key.ID,
		Template: "credit-card-bin",
	})
	if err != nil {
		t.Fatalf("CreateTransformation(credit-card-bin): %v", err)
	}
	encBin, err := svc.Encode(binTrans.ID, origCC)
	if err != nil {
		t.Fatalf("Encode PCI BIN FF1: %v", err)
	}
	if !strings.HasPrefix(encBin, "4532-01") || !strings.HasSuffix(encBin, "-0366") || encBin == origCC {
		t.Fatalf("PCI BIN/Last-4 not preserved: orig=%s enc=%s", origCC, encBin)
	}
	decBin, err := svc.Decode(binTrans.ID, encBin)
	if err != nil || decBin != origCC {
		t.Fatalf("Decode PCI BIN FF1 mismatch: got=%s want=%s err=%v", decBin, origCC, err)
	}

	// 2. Blind Indexing (Deterministic Pseudonymization)
	biTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "email-blind-index",
		Type:     TypeBlindIndex,
		KeyID:    key.ID,
		Template: "email",
	})
	if err != nil {
		t.Fatalf("CreateTransformation(blind-index): %v", err)
	}
	idx1, err := svc.Encode(biTrans.ID, "Alice@Company.com")
	if err != nil {
		t.Fatalf("Encode blind-index: %v", err)
	}
	idx2, err := svc.Encode(biTrans.ID, "alice@company.com")
	if err != nil || idx1 != idx2 || !strings.HasPrefix(idx1, "idx_") {
		t.Fatalf("Blind index not deterministic/case-normalized: idx1=%s idx2=%s err=%v", idx1, idx2, err)
	}
	if _, err := svc.Decode(biTrans.ID, idx1); err == nil {
		t.Fatalf("expected error decoding one-way blind-index")
	}

	// 3. Convergent & Expiring Tokenization
	convTrans, err := svc.CreateTransformation(CreateRequest{
		Name:       "email-conv-tok",
		Type:       TypeTokenization,
		KeyID:      key.ID,
		Template:   "email",
		Convergent: true,
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("CreateTransformation(convergent-token): %v", err)
	}
	t1, err := svc.Encode(convTrans.ID, "bob@example.com")
	if err != nil {
		t.Fatalf("Encode convergent token 1: %v", err)
	}
	t2, err := svc.Encode(convTrans.ID, "bob@example.com")
	if err != nil || t1 != t2 {
		t.Fatalf("Convergent token mismatch: t1=%s t2=%s err=%v", t1, t2, err)
	}
	decTok, err := svc.Decode(convTrans.ID, t1)
	if err != nil || decTok != "bob@example.com" {
		t.Fatalf("Decode convergent token failed: got=%s err=%v", decTok, err)
	}
	// Simulate expiration
	past := time.Now().UTC().Add(-1 * time.Second)
	store.mu.Lock()
	store.tokens[t1].ExpiresAt = &past
	store.mu.Unlock()
	if _, err := svc.Decode(convTrans.ID, t1); err == nil {
		t.Fatalf("expected expired token decode to fail")
	}

	// 4. Masking SSN
	maskTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "ssn-mask",
		Type:     TypeMasking,
		Template: "ssn",
		KeepLast: 4,
	})
	if err != nil {
		t.Fatalf("CreateTransformation(masking): %v", err)
	}
	masked, err := svc.Encode(maskTrans.ID, "123-45-6789")
	if err != nil || masked != "***-**-6789" {
		t.Fatalf("unexpected masked SSN: %q err=%v", masked, err)
	}

	// 5. Batch & Structured JSON Field Transform
	doc := map[string]interface{}{
		"customer": map[string]interface{}{
			"name":  "Alice",
			"email": "alice@example.com",
		},
		"payment": map[string]interface{}{
			"card": origCC,
		},
	}
	rules := map[string]string{
		"payment.card":   "cc-pci-bin",
		"customer.email": "email-blind-index",
	}
	encDoc, err := svc.TransformJSON(doc, rules, "", false)
	if err != nil {
		t.Fatalf("TransformJSON encode: %v", err)
	}
	encCard := encDoc["payment"].(map[string]interface{})["card"].(string)
	if !strings.HasPrefix(encCard, "4532-01") || encCard == origCC {
		t.Fatalf("JSON card transform unexpected: %s", encCard)
	}
	decDoc, err := svc.TransformJSON(encDoc, map[string]string{"payment.card": "cc-pci-bin"}, "", true)
	if err != nil {
		t.Fatalf("TransformJSON decode: %v", err)
	}
	if decDoc["payment"].(map[string]interface{})["card"].(string) != origCC {
		t.Fatalf("JSON card decode mismatch")
	}

	// 6. LLM Free-Text PII Redaction & Re-hydration
	prompt := "Please refund card 4532-0151-1283-0366 for Alice (SSN 123-45-6789, email alice@acme.io, phone 555-867-5309)."
	redacted, err := svc.RedactText(key.ID, prompt, 300)
	if err != nil {
		t.Fatalf("RedactText: %v", err)
	}
	if len(redacted.Entities) != 4 {
		t.Fatalf("expected 4 redacted PII entities, got %d: %+v", len(redacted.Entities), redacted.Entities)
	}
	if strings.Contains(redacted.RedactedText, "4532") || strings.Contains(redacted.RedactedText, "123-45-6789") || strings.Contains(redacted.RedactedText, "alice@acme.io") {
		t.Fatalf("PII leaked in redacted text: %s", redacted.RedactedText)
	}
	rehydrated, err := svc.RehydrateText(key.ID, redacted.RedactedText)
	if err != nil {
		t.Fatalf("RehydrateText: %v", err)
	}
	if rehydrated != prompt {
		t.Fatalf("RehydrateText mismatch:\ngot:  %s\nwant: %s", rehydrated, prompt)
	}
}
