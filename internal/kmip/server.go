package kmip

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

// ServerConfig configures the OASIS KMIP 1.4/2.1 TLS/mTLS server.
type ServerConfig struct {
	Addr             string
	CertFile         string
	KeyFile          string
	CAFile           string
	TLSConfig        *tls.Config // Optional pre-built TLS config (useful for tests)
	RequireClient    bool
	VerifyClientCert func(rawCerts [][]byte, extraRoots *x509.CertPool) error
}

// OperationLog records a recent KMIP operation for observability in the console.
type OperationLog struct {
	Timestamp time.Time `json:"timestamp"`
	Client    string    `json:"client"`
	Operation string    `json:"operation"`
	ObjectID  string    `json:"object_id,omitempty"`
	Status    string    `json:"status"`
}

// ServerStatus reports live KMIP server telemetry.
type ServerStatus struct {
	Enabled         bool           `json:"enabled"`
	Listening       bool           `json:"listening"`
	Address         string         `json:"address"`
	Protocol        string         `json:"protocol"`
	ActiveSessions  int64          `json:"active_sessions"`
	TotalOperations int64          `json:"total_operations"`
	SupportedOps    []string       `json:"supported_operations"`
	RecentOps       []OperationLog `json:"recent_operations"`
}

// Server is an OASIS KMIP 1.4 / 2.1 server backed by CryptKeeper's KMaaS engine.
type Server struct {
	cfg      ServerConfig
	kms      *kms.Service
	wal      *wal.WAL
	logger   *slog.Logger
	listener net.Listener

	activeSessions atomic.Int64
	totalOps       atomic.Int64

	mu        sync.RWMutex
	listening bool
	recentOps []OperationLog
}

// NewServer constructs a KMIP Server backed by kms.Service.
func NewServer(cfg ServerConfig, kmsSvc *kms.Service, w *wal.WAL, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:       cfg,
		kms:       kmsSvc,
		wal:       w,
		logger:    logger,
		recentOps: make([]OperationLog, 0, 50),
	}
}

// Start binds the TLS listener and serves KMIP TTLV connections until Stop is called.
func (s *Server) Start() error {
	tlsCfg := s.cfg.TLSConfig
	if tlsCfg == nil {
		cert, err := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("kmip: load server cert: %w", err)
		}
		clientAuth := tls.VerifyClientCertIfGiven
		if s.cfg.RequireClient {
			if s.cfg.VerifyClientCert != nil {
				clientAuth = tls.RequireAnyClientCert
			} else {
				clientAuth = tls.RequireAndVerifyClientCert
			}
		}
		var caPool *x509.CertPool
		if s.cfg.CAFile != "" {
			caPEM, err := os.ReadFile(s.cfg.CAFile)
			if err != nil {
				return fmt.Errorf("kmip: load CA file: %w", err)
			}
			caPool = x509.NewCertPool()
			caPool.AppendCertsFromPEM(caPEM)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			ClientAuth:   clientAuth,
		}
		if s.cfg.RequireClient && s.cfg.VerifyClientCert != nil {
			// Leave ClientCAs nil so TLS CertificateRequest allows certs issued by dynamically added PKI Sub-CAs;
			// VerifyPeerCertificate enforces strict chain + ClientAuth EKU + live revocation verification.
			verifyFn := s.cfg.VerifyClientCert
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyFn(rawCerts, caPool)
			}
		} else {
			tlsCfg.ClientCAs = caPool
		}
	}

	ln, err := tls.Listen("tcp", s.cfg.Addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("kmip: listen on %s: %w", s.cfg.Addr, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.listening = true
	s.mu.Unlock()

	s.logger.Info("KMIP 1.4/2.1 TLS server listening", "addr", ln.Addr().String())

	go s.acceptLoop(ln)
	return nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.cfg.Addr
}

// Stop closes the KMIP listener gracefully.
func (s *Server) Stop() error {
	s.mu.Lock()
	s.listening = false
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Status returns live KMIP server telemetry for REST / UI.
func (s *Server) Status() ServerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	recent := make([]OperationLog, len(s.recentOps))
	for i := range s.recentOps {
		recent[len(s.recentOps)-1-i] = s.recentOps[i]
	}

	addr := s.cfg.Addr
	if s.listener != nil {
		addr = s.listener.Addr().String()
	}

	return ServerStatus{
		Enabled:         true,
		Listening:       s.listening,
		Address:         addr,
		Protocol:        "OASIS KMIP 1.4 / 2.1 (TTLV over TLS/mTLS)",
		ActiveSessions:  s.activeSessions.Load(),
		TotalOperations: s.totalOps.Load(),
		SupportedOps: []string{
			"DiscoverVersions", "Query", "Create", "CreateKeyPair", "Register",
			"Rekey", "Locate", "Get", "GetAttributes", "Activate", "Revoke",
			"Destroy", "Encrypt", "Decrypt", "Sign", "SignatureVerify", "MAC",
		},
		RecentOps: recent,
	}
}

func (s *Server) recordOp(client, op, objID, status string) {
	s.totalOps.Add(1)
	s.mu.Lock()
	entry := OperationLog{
		Timestamp: time.Now().UTC(),
		Client:    client,
		Operation: op,
		ObjectID:  objID,
		Status:    status,
	}
	if len(s.recentOps) >= 50 {
		s.recentOps = append(s.recentOps[1:], entry)
	} else {
		s.recentOps = append(s.recentOps, entry)
	}
	s.mu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	s.activeSessions.Add(1)
	defer s.activeSessions.Add(-1)

	clientID := conn.RemoteAddr().String()
	if tlsConn, ok := conn.(*tls.Conn); ok {
		_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			s.logger.Warn("KMIP TLS handshake failed", "remote", clientID, "error", err)
			return
		}
		_ = tlsConn.SetDeadline(time.Time{})
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			clientID = state.PeerCertificates[0].Subject.CommonName
		}
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		req, err := Decode(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logger.Debug("KMIP connection closed", "client", clientID, "error", err)
			}
			return
		}

		resp := s.handleRequestMessage(clientID, req)
		wire, err := Encode(resp)
		if err != nil {
			s.logger.Error("KMIP encode response failed", "error", err)
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := conn.Write(wire); err != nil {
			return
		}
	}
}

func (s *Server) handleRequestMessage(clientID string, req Item) Item {
	major, minor := int32(2), int32(1)
	if hdr, ok := req.Find(TagRequestHeader); ok {
		if pv, ok := hdr.Find(TagProtocolVersion); ok {
			if maj, ok := pv.Find(TagProtocolVersionMajor); ok {
				major = maj.IntVal
			}
			if min, ok := pv.Find(TagProtocolVersionMinor); ok {
				minor = min.IntVal
			}
		}
	}

	batchItems := req.FindAll(TagBatchItem)
	respItems := make([]Item, 0, len(batchItems))

	for _, bi := range batchItems {
		opItem, ok := bi.Find(TagOperation)
		if !ok {
			respItems = append(respItems, errBatchItem(0, ReasonInvalidMessage, "missing Operation tag"))
			continue
		}
		payload, _ := bi.Find(TagRequestPayload)
		if payload == nil {
			empty := Struct(TagRequestPayload)
			payload = &empty
		}
		respItems = append(respItems, s.dispatchOp(clientID, opItem.EnumVal, *payload))
	}

	children := []Item{
		Struct(TagResponseHeader,
			Struct(TagProtocolVersion,
				Int(TagProtocolVersionMajor, major),
				Int(TagProtocolVersionMinor, minor),
			),
			DateTime(TagTimeStamp, time.Now().UTC()),
			Int(TagBatchCount, int32(len(respItems))),
		),
	}
	children = append(children, respItems...)
	return Struct(TagResponseMessage, children...)
}

func okBatchItem(op uint32, payloadChildren ...Item) Item {
	return Struct(TagBatchItem,
		Enum(TagOperation, op),
		Enum(TagResultStatus, StatusSuccess),
		Struct(TagResponsePayload, payloadChildren...),
	)
}

func errBatchItem(op, reason uint32, msg string) Item {
	return Struct(TagBatchItem,
		Enum(TagOperation, op),
		Enum(TagResultStatus, StatusOperationFailed),
		Enum(TagResultReason, reason),
		Text(TagResultMessage, msg),
	)
}

func kmipAlgToKMS(algEnum uint32, algName string, keyLen int32) string {
	if algName != "" {
		return algName
	}
	switch algEnum {
	case KMIPAlgAES:
		return kms.AlgAES256GCM
	case KMIPAlgChaCha20:
		return kms.AlgChaCha20Poly1305
	case KMIPAlgHMACSHA256:
		return kms.AlgHMACSHA256
	case KMIPAlgRSA:
		if keyLen >= 4096 {
			return kms.AlgRSA4096
		}
		return kms.AlgRSA2048
	case KMIPAlgECDSA:
		if keyLen >= 384 {
			return kms.AlgECDSAP384
		}
		return kms.AlgECDSAP256
	case KMIPAlgEd25519:
		return kms.AlgEd25519
	case KMIPAlgMLKEM768:
		return kms.AlgMLKEM768
	case KMIPAlgMLKEM1024:
		return kms.AlgMLKEM1024
	case KMIPAlgX25519MLKEM768:
		return kms.AlgX25519MLKEM768
	case KMIPAlgMLDSA65:
		return kms.AlgMLDSA65
	case KMIPAlgMLDSA87:
		return kms.AlgMLDSA87
	default:
		return kms.AlgAES256GCM
	}
}

func kmsStateToKMIP(st models.KeyState) uint32 {
	switch st {
	case models.KeyStatePreActive:
		return KMIPStatePreActive
	case models.KeyStateActive:
		return KMIPStateActive
	case models.KeyStateDeactivated:
		return KMIPStateDeactivated
	case models.KeyStateCompromised:
		return KMIPStateCompromised
	case models.KeyStateDestroyed:
		return KMIPStateDestroyed
	default:
		return KMIPStateActive
	}
}

func extractAlgAndName(payload Item) (alg string, name string) {
	var algEnum uint32
	var algName string
	var keyLen int32

	inspect := func(container Item) {
		if a, ok := container.Find(TagCryptographicAlgorithm); ok {
			algEnum = a.EnumVal
		}
		if an, ok := container.Find(TagAlgorithmName); ok {
			algName = an.StrVal
		}
		if kl, ok := container.Find(TagCryptographicLength); ok {
			keyLen = kl.IntVal
		}
		if n, ok := container.Find(TagName); ok {
			if nv, ok := n.Find(TagNameValue); ok {
				name = nv.StrVal
			}
		}
		for _, attr := range container.FindAll(TagAttribute) {
			an, _ := attr.Find(TagAttributeName)
			av, _ := attr.Find(TagAttributeValue)
			if an != nil && av != nil {
				switch an.StrVal {
				case "Cryptographic Algorithm":
					algEnum = av.EnumVal
				case "Cryptographic Length":
					keyLen = av.IntVal
				case "Name":
					if nv, ok := av.Find(TagNameValue); ok {
						name = nv.StrVal
					} else if av.StrVal != "" {
						name = av.StrVal
					}
				}
			}
		}
	}

	inspect(payload)
	if ta, ok := payload.Find(TagTemplateAttribute); ok {
		inspect(*ta)
	}
	return kmipAlgToKMS(algEnum, algName, keyLen), name
}

func (s *Server) dispatchOp(clientID string, op uint32, payload Item) Item {
	switch op {
	case OpDiscoverVersions:
		s.recordOp(clientID, "DiscoverVersions", "", "Success")
		return okBatchItem(op,
			Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 2), Int(TagProtocolVersionMinor, 1)),
			Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 2), Int(TagProtocolVersionMinor, 0)),
			Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, 1), Int(TagProtocolVersionMinor, 4)),
		)

	case OpQuery:
		s.recordOp(clientID, "Query", "", "Success")
		return okBatchItem(op,
			Text(TagVendorIdentification, "CryptKeeper PQC KMaaS / KMIP Server"),
			Struct(TagServerInformation,
				Text(TagServerName, "cryptkeeper-kmip"),
			),
			Enum(TagOperation, OpCreate),
			Enum(TagOperation, OpCreateKeyPair),
			Enum(TagOperation, OpRegister),
			Enum(TagOperation, OpRekey),
			Enum(TagOperation, OpLocate),
			Enum(TagOperation, OpGet),
			Enum(TagOperation, OpGetAttributes),
			Enum(TagOperation, OpActivate),
			Enum(TagOperation, OpRevoke),
			Enum(TagOperation, OpDestroy),
			Enum(TagOperation, OpEncrypt),
			Enum(TagOperation, OpDecrypt),
			Enum(TagOperation, OpSign),
			Enum(TagOperation, OpSignatureVerify),
			Enum(TagOperation, OpMAC),
		)

	case OpCreate:
		alg, name := extractAlgAndName(payload)
		key, err := s.kms.CreateKey(kms.CreateKeyRequest{
			Name:      name,
			Algorithm: alg,
			Origin:    "kmip",
			CreatedBy: "kmip:" + clientID,
		})
		if err != nil {
			s.recordOp(clientID, "Create", name, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Create", key.ID, "Success")
		return okBatchItem(op,
			Enum(TagObjectType, ObjSymmetricKey),
			Text(TagUniqueIdentifier, key.ID),
		)

	case OpCreateKeyPair:
		alg, name := extractAlgAndName(payload)
		if alg == kms.AlgAES256GCM {
			alg = kms.AlgMLDSA65 // Default keypair to PQC ML-DSA-65 if unspecified
		}
		key, err := s.kms.CreateKey(kms.CreateKeyRequest{
			Name:      name,
			Algorithm: alg,
			Origin:    "kmip",
			CreatedBy: "kmip:" + clientID,
		})
		if err != nil {
			s.recordOp(clientID, "CreateKeyPair", name, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "CreateKeyPair", key.ID, "Success")
		return okBatchItem(op,
			Text(TagPrivateKeyUniqueID, key.ID),
			Text(TagPublicKeyUniqueID, key.ID),
		)

	case OpRegister:
		alg, name := extractAlgAndName(payload)
		var rawMat []byte
		if km, ok := payload.Find(TagKeyMaterial); ok {
			rawMat = km.BytesVal
		} else if sk, ok := payload.Find(TagSymmetricKey); ok {
			if kb, ok := sk.Find(TagKeyBlock); ok {
				if kv, ok := kb.Find(TagKeyValue); ok {
					if km, ok := kv.Find(TagKeyMaterial); ok {
						rawMat = km.BytesVal
					}
				}
			}
		}
		key, err := s.kms.ImportKey(kms.CreateKeyRequest{
			Name:      name,
			Algorithm: alg,
			Origin:    "kmip",
			CreatedBy: "kmip:" + clientID,
		}, rawMat, nil)
		if err != nil {
			s.recordOp(clientID, "Register", name, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Register", key.ID, "Success")
		return okBatchItem(op, Text(TagUniqueIdentifier, key.ID))

	case OpRekey:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		key, err := s.kms.RotateKey(uid.StrVal, "kmip:"+clientID)
		if err != nil {
			s.recordOp(clientID, "Rekey", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Rekey", key.ID, "Success")
		return okBatchItem(op, Text(TagUniqueIdentifier, key.ID))

	case OpLocate:
		keys, err := s.kms.ListKeys()
		if err != nil {
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		_, filterName := extractAlgAndName(payload)
		items := make([]Item, 0, len(keys))
		for _, k := range keys {
			if filterName != "" && k.Name != filterName {
				continue
			}
			items = append(items, Text(TagUniqueIdentifier, k.ID))
		}
		s.recordOp(clientID, "Locate", filterName, "Success")
		return okBatchItem(op, items...)

	case OpGet:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		mat, pub, key, err := s.kms.ExportRawMaterial(uid.StrVal)
		if err != nil {
			s.recordOp(clientID, "Get", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonItemNotFound, err.Error())
		}
		objType := ObjSymmetricKey
		objTag := TagSymmetricKey
		if key.KeyType == "asymmetric" || key.KeyType == "kem" {
			objType = ObjPrivateKey
			objTag = TagPrivateKey
		}
		keyBlockChildren := []Item{
			Struct(TagKeyValue, Bytes(TagKeyMaterial, mat)),
			Text(TagAlgorithmName, key.Algorithm),
		}
		if len(pub) > 0 {
			keyBlockChildren = append(keyBlockChildren, Bytes(TagPublicKey, pub))
		}
		s.recordOp(clientID, "Get", key.ID, "Success")
		return okBatchItem(op,
			Enum(TagObjectType, objType),
			Text(TagUniqueIdentifier, key.ID),
			Struct(objTag, Struct(TagKeyBlock, keyBlockChildren...)),
		)

	case OpGetAttributes:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		key, err := s.kms.GetKey(uid.StrVal)
		if err != nil {
			s.recordOp(clientID, "GetAttributes", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonItemNotFound, err.Error())
		}
		s.recordOp(clientID, "GetAttributes", key.ID, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, key.ID),
			Struct(TagAttribute, Text(TagAttributeName, "Name"), Text(TagAttributeValue, key.Name)),
			Struct(TagAttribute, Text(TagAttributeName, "Algorithm"), Text(TagAttributeValue, key.Algorithm)),
			Struct(TagAttribute, Text(TagAttributeName, "State"), Enum(TagAttributeValue, kmsStateToKMIP(key.State))),
			Struct(TagAttribute, Text(TagAttributeName, "PostQuantum"), Bool(TagAttributeValue, key.IsPQC)),
			Struct(TagAttribute, Text(TagAttributeName, "Version"), Int(TagAttributeValue, int32(key.CurrentVersion))),
		)

	case OpActivate:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		if _, err := s.kms.SetKeyState(uid.StrVal, models.KeyStateActive, "kmip:"+clientID); err != nil {
			s.recordOp(clientID, "Activate", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Activate", uid.StrVal, "Success")
		return okBatchItem(op, Text(TagUniqueIdentifier, uid.StrVal))

	case OpRevoke:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		if _, err := s.kms.SetKeyState(uid.StrVal, models.KeyStateDeactivated, "kmip:"+clientID); err != nil {
			s.recordOp(clientID, "Revoke", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Revoke", uid.StrVal, "Success")
		return okBatchItem(op, Text(TagUniqueIdentifier, uid.StrVal))

	case OpDestroy:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		if _, err := s.kms.SetKeyState(uid.StrVal, models.KeyStateDestroyed, "kmip:"+clientID); err != nil {
			s.recordOp(clientID, "Destroy", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Destroy", uid.StrVal, "Success")
		return okBatchItem(op, Text(TagUniqueIdentifier, uid.StrVal))

	case OpEncrypt:
		uid, ok := payload.Find(TagUniqueIdentifier)
		data, ok2 := payload.Find(TagData)
		if !ok || !ok2 {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier and Data are required")
		}
		ct, _, err := s.kms.Encrypt(uid.StrVal, data.BytesVal, nil)
		if err != nil {
			s.recordOp(clientID, "Encrypt", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Encrypt", uid.StrVal, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, uid.StrVal),
			Bytes(TagData, []byte(ct)),
		)

	case OpDecrypt:
		uid, ok := payload.Find(TagUniqueIdentifier)
		data, ok2 := payload.Find(TagData)
		if !ok || !ok2 {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier and Data are required")
		}
		pt, err := s.kms.Decrypt(uid.StrVal, string(data.BytesVal), nil)
		if err != nil {
			s.recordOp(clientID, "Decrypt", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Decrypt", uid.StrVal, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, uid.StrVal),
			Bytes(TagData, pt),
		)

	case OpSign, OpMAC:
		uid, ok := payload.Find(TagUniqueIdentifier)
		data, ok2 := payload.Find(TagData)
		if !ok || !ok2 {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier and Data are required")
		}
		sig, _, err := s.kms.Sign(uid.StrVal, data.BytesVal)
		if err != nil {
			s.recordOp(clientID, "Sign", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		outTag := TagSignatureData
		opName := "Sign"
		if op == OpMAC {
			outTag = TagMACData
			opName = "MAC"
		}
		s.recordOp(clientID, opName, uid.StrVal, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, uid.StrVal),
			Bytes(outTag, sig),
		)

	case OpSignatureVerify:
		uid, ok := payload.Find(TagUniqueIdentifier)
		data, ok2 := payload.Find(TagData)
		sig, ok3 := payload.Find(TagSignatureData)
		if !ok || !ok2 || !ok3 {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier, Data, and SignatureData are required")
		}
		valid, err := s.kms.Verify(uid.StrVal, data.BytesVal, sig.BytesVal, 0)
		if err != nil {
			s.recordOp(clientID, "SignatureVerify", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		var indicator uint32 = 0x00000002 // Invalid
		if valid {
			indicator = 0x00000001 // Valid
		}
		s.recordOp(clientID, "SignatureVerify", uid.StrVal, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, uid.StrVal),
			Enum(TagValidityIndicator, indicator),
		)

	default:
		_ = base64.StdEncoding
		s.recordOp(clientID, fmt.Sprintf("0x%02x", op), "", "Unsupported")
		return errBatchItem(op, ReasonOperationNotSupported, fmt.Sprintf("unsupported KMIP operation 0x%02x", op))
	}
}
