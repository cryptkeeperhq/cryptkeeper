package transform

import (
	"testing"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func TestTransformEngineFPEMaskingAndTokenization(t *testing.T) {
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

	svc := NewService(NewMemoryStore(), kmsSvc, w)

	// 1. FPE Credit Card (preserves dashes and 16-digit length!)
	ccTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "cc-fpe",
		Type:     TypeFPE,
		KeyID:    key.ID,
		Template: "credit-card",
	})
	if err != nil {
		t.Fatalf("CreateTransformation(fpe): %v", err)
	}
	origCC := "4532-0151-1283-0366"
	encCC, err := svc.Encode(ccTrans.ID, origCC)
	if err != nil {
		t.Fatalf("Encode FPE: %v", err)
	}
	if len(encCC) != len(origCC) || encCC == origCC || encCC[4] != '-' || encCC[9] != '-' {
		t.Fatalf("FPE did not preserve credit-card format: orig=%s enc=%s", origCC, encCC)
	}
	decCC, err := svc.Decode(ccTrans.ID, encCC)
	if err != nil || decCC != origCC {
		t.Fatalf("Decode FPE mismatch: got=%s want=%s err=%v", decCC, origCC, err)
	}

	// 2. Masking SSN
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

	// 3. Tokenization (reversible via KMS!)
	tokTrans, err := svc.CreateTransformation(CreateRequest{
		Name:     "email-tok",
		Type:     TypeTokenization,
		KeyID:    key.ID,
		Template: "email",
	})
	if err != nil {
		t.Fatalf("CreateTransformation(tokenization): %v", err)
	}
	tok, err := svc.Encode(tokTrans.ID, "alice@company.com")
	if err != nil {
		t.Fatalf("Encode Token: %v", err)
	}
	unpacked, err := svc.Decode(tokTrans.ID, tok)
	if err != nil || unpacked != "alice@company.com" {
		t.Fatalf("Decode Token mismatch: got=%q err=%v", unpacked, err)
	}
}
