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

	// 4. OASIS Baseline Profile wire-format checks (PyKMIP strict parser requirements)
	// 4a. DiscoverVersions intersection with KMIP 1.2
	dv2 := sendKMIP(t, conn, OpDiscoverVersions,
		Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 1), Int(TagProtocolVersionMinor, 2)),
		Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 2), Int(TagProtocolVersionMinor, 1)),
	)
	if len(dv2.FindAll(TagProtocolVersion)) != 2 {
		t.Fatalf("expected 2 intersected protocol versions, got %d", len(dv2.FindAll(TagProtocolVersion)))
	}

	// 4b. Query strict OASIS tag order (Operation -> ObjectType -> VendorIdentification -> ServerInformation)
	qr := sendKMIP(t, conn, OpQuery, Enum(TagQueryFunction, QueryOperations), Enum(TagQueryFunction, QueryObjects), Enum(TagQueryFunction, QueryServerInformation))
	if len(qr.Children) < 4 || qr.Children[0].Tag != TagOperation {
		t.Fatalf("Query response must emit Operation tags first per OASIS spec, got first tag 0x%06x", qr.Children[0].Tag)
	}

	// 4c. Get returns KeyBlock with mandatory KeyFormatType first and no illegal tags
	getResp := sendKMIP(t, conn, OpGet, Text(TagUniqueIdentifier, aesUID.StrVal))
	sk, ok := getResp.Find(TagSymmetricKey)
	if !ok {
		t.Fatalf("expected SymmetricKey in Get response")
	}
	kb, ok := sk.Find(TagKeyBlock)
	if !ok || len(kb.Children) < 4 || kb.Children[0].Tag != TagKeyFormatType || kb.Children[0].EnumVal != KeyFormatRaw {
		t.Fatalf("KeyBlock must start with mandatory KeyFormatType=Raw, got %+v", kb)
	}

	// 4d. GetAttributeList & GetAttributes (OASIS Name struct + x- custom attrs + filter)
	attrList := sendKMIP(t, conn, OpGetAttributeList, Text(TagUniqueIdentifier, aesUID.StrVal))
	if len(attrList.FindAll(TagAttributeName)) < 7 {
		t.Fatalf("expected >=7 attribute names in GetAttributeList, got %d", len(attrList.FindAll(TagAttributeName)))
	}
	attrs := sendKMIP(t, conn, OpGetAttributes, Text(TagUniqueIdentifier, aesUID.StrVal), Text(TagAttributeName, "Name"))
	attrItems := attrs.FindAll(TagAttribute)
	if len(attrItems) != 1 {
		t.Fatalf("expected filtered GetAttributes to return 1 attribute, got %d", len(attrItems))
	}
	av, _ := attrItems[0].Find(TagAttributeValue)
	if av == nil || av.Type != TypeStructure {
		t.Fatalf("OASIS Name AttributeValue must be a Structure (NameValue + NameType), got %+v", av)
	}

	// 4e. Locate, Rekey, Revoke (with KeyCompromise -> Compromised), Destroy
	loc := sendKMIP(t, conn, OpLocate)
	if len(loc.FindAll(TagUniqueIdentifier)) != 2 {
		t.Fatalf("expected 2 located keys, got %d", len(loc.FindAll(TagUniqueIdentifier)))
	}
	sendKMIP(t, conn, OpRekey, Text(TagUniqueIdentifier, aesUID.StrVal))
	sendKMIP(t, conn, OpRevoke,
		Text(TagUniqueIdentifier, aesUID.StrVal),
		Struct(TagRevocationReason, Enum(TagRevocationReasonCode, RevocationKeyCompromise)),
	)
	stateAttrs := sendKMIP(t, conn, OpGetAttributes, Text(TagUniqueIdentifier, aesUID.StrVal), Text(TagAttributeName, "State"))
	if stAttr := stateAttrs.FindAll(TagAttribute); len(stAttr) == 1 {
		if stVal, ok := stAttr[0].Find(TagAttributeValue); !ok || stVal.EnumVal != KMIPStateCompromised {
			t.Fatalf("expected KeyCompromise revoke to set Compromised state (4), got %+v", stVal)
		}
	}
	sendKMIP(t, conn, OpDestroy, Text(TagUniqueIdentifier, aesUID.StrVal))

	if st := srv.Status(); st.TotalOperations < 14 {
		t.Fatalf("expected >=14 KMIP ops recorded, got %d", st.TotalOperations)
	}
}
