package kmip

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
}

func sendKMIP(t *testing.T, conn net.Conn, op uint32, payloadChildren ...Item) Item {
	t.Helper()
	req := Struct(TagRequestMessage,
		Struct(TagRequestHeader,
			Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 2), Int(TagProtocolVersionMinor, 1)),
			Int(TagBatchCount, 1),
		),
		Struct(TagBatchItem,
			Enum(TagOperation, op),
			Struct(TagRequestPayload, payloadChildren...),
		),
	)
	wire, err := Encode(req)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp, err := Decode(conn)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	bi, ok := resp.Find(TagBatchItem)
	if !ok {
		t.Fatalf("missing BatchItem in response")
	}
	st, _ := bi.Find(TagResultStatus)
	if st == nil || st.EnumVal != StatusSuccess {
		msg, _ := bi.Find(TagResultMessage)
		t.Fatalf("KMIP op 0x%02x failed: %v", op, msg)
	}
	pl, _ := bi.Find(TagResponsePayload)
	if pl == nil {
		t.Fatalf("missing ResponsePayload")
	}
	return *pl
}

func TestKMIPServerEndToEndWithPQC(t *testing.T) {
	w, err := wal.Open(t.TempDir(), wal.DeriveKey([]byte("kmip-test")))
	if err != nil {
		t.Fatalf("wal.Open: %v", err)
	}
	defer w.Close()

	kmsSvc, err := kms.NewService(kms.NewMemoryStore(), w, kms.DeriveBarrierKey([]byte("kmip-test")))
	if err != nil {
		t.Fatalf("kms.NewService: %v", err)
	}

	srv := NewServer(ServerConfig{
		Addr:      "127.0.0.1:0",
		TLSConfig: selfSignedTLSConfig(t),
	}, kmsSvc, w, nil)

	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	conn, err := tls.Dial("tcp", srv.Addr(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	// 1. DiscoverVersions & Query
	dv := sendKMIP(t, conn, OpDiscoverVersions)
	if len(dv.FindAll(TagProtocolVersion)) < 2 {
		t.Fatalf("expected multiple KMIP versions, got %+v", dv)
	}
	sendKMIP(t, conn, OpQuery)

	// 2. Create AES-256 symmetric key & Encrypt/Decrypt
	created := sendKMIP(t, conn, OpCreate,
		Enum(TagObjectType, ObjSymmetricKey),
		Struct(TagTemplateAttribute,
			Enum(TagCryptographicAlgorithm, KMIPAlgAES),
			Int(TagCryptographicLength, 256),
			Struct(TagName, Text(TagNameValue, "kmip-aes-key")),
		),
	)
	aesUID, _ := created.Find(TagUniqueIdentifier)
	if aesUID == nil || aesUID.StrVal == "" {
		t.Fatal("missing AES UniqueIdentifier")
	}

	encResp := sendKMIP(t, conn, OpEncrypt,
		Text(TagUniqueIdentifier, aesUID.StrVal),
		Bytes(TagData, []byte("hello-kmip-world")),
	)
	ctItem, _ := encResp.Find(TagData)
	decResp := sendKMIP(t, conn, OpDecrypt,
		Text(TagUniqueIdentifier, aesUID.StrVal),
		Bytes(TagData, ctItem.BytesVal),
	)
	ptItem, _ := decResp.Find(TagData)
	if !bytes.Equal(ptItem.BytesVal, []byte("hello-kmip-world")) {
		t.Fatalf("KMIP decrypt mismatch: got %q", ptItem.BytesVal)
	}

	// 3. Create Post-Quantum ML-DSA-65 KeyPair & Sign/Verify over KMIP!
	pqcPair := sendKMIP(t, conn, OpCreateKeyPair,
		Struct(TagTemplateAttribute,
			Enum(TagCryptographicAlgorithm, KMIPAlgMLDSA65),
			Struct(TagName, Text(TagNameValue, "kmip-pqc-mldsa65")),
		),
	)
	pqcUID, _ := pqcPair.Find(TagPrivateKeyUniqueID)
	if pqcUID == nil || pqcUID.StrVal == "" {
		t.Fatal("missing PQC PrivateKeyUniqueID")
	}

	signResp := sendKMIP(t, conn, OpSign,
		Text(TagUniqueIdentifier, pqcUID.StrVal),
		Bytes(TagData, []byte("quantum-safe-message")),
	)
	sigItem, _ := signResp.Find(TagSignatureData)

	verifyResp := sendKMIP(t, conn, OpSignatureVerify,
		Text(TagUniqueIdentifier, pqcUID.StrVal),
		Bytes(TagData, []byte("quantum-safe-message")),
		Bytes(TagSignatureData, sigItem.BytesVal),
	)
	vi, _ := verifyResp.Find(TagValidityIndicator)
	if vi == nil || vi.EnumVal != 1 {
		t.Fatalf("expected valid PQC signature via KMIP, got %+v", vi)
	}

	// 4. Locate, Rekey, Revoke, Destroy
	loc := sendKMIP(t, conn, OpLocate)
	if len(loc.FindAll(TagUniqueIdentifier)) != 2 {
		t.Fatalf("expected 2 located keys, got %d", len(loc.FindAll(TagUniqueIdentifier)))
	}
	sendKMIP(t, conn, OpRekey, Text(TagUniqueIdentifier, aesUID.StrVal))
	sendKMIP(t, conn, OpRevoke, Text(TagUniqueIdentifier, aesUID.StrVal))
	sendKMIP(t, conn, OpDestroy, Text(TagUniqueIdentifier, aesUID.StrVal))

	if st := srv.Status(); st.TotalOperations < 10 {
		t.Fatalf("expected >=10 KMIP ops recorded, got %d", st.TotalOperations)
	}
}
