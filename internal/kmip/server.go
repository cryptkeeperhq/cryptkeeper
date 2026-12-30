package kmip

import (
	"crypto/ed25519"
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
	"github.com/go-pg/pg/v10"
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
	// Authorize enforces deny-by-default RBAC for every KMIP operation (clientCN, kmsAction, keyName).
	Authorize func(clientCN, action, resource string) error
	// IsSealed returns true when the CryptKeeper barrier is sealed.
	IsSealed func() bool
	// IsEnabled returns false when the KMIP module is globally disabled via Admin Plane.
	IsEnabled func() bool
	// ValidateKeyCreation enforces global GovernancePolicy on KMIP OpCreate/OpCreateKeyPair/OpRegister.
	ValidateKeyCreation func(algorithm string, tags map[string]string) error
}

// OperationLog records a recent KMIP operation for observability in the console.
type OperationLog struct {
	Timestamp time.Time `json:"timestamp"`
	Client    string    `json:"client"`
	Operation string    `json:"operation"`
	ObjectID  string    `json:"object_id,omitempty"`
	Status    string    `json:"status"`
}

type kmipOperationRow struct {
	tableName struct{}  `pg:"kmip_operations"`
	ID        int64     `pg:"id,pk"`
	Timestamp time.Time `pg:"timestamp"`
	Client    string    `pg:"client"`
	Operation string    `pg:"operation"`
	ObjectID  string    `pg:"object_id"`
	Status    string    `pg:"status"`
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
	db       *pg.DB
	logger   *slog.Logger
	listener net.Listener

	activeSessions atomic.Int64
	totalOps       atomic.Int64

	mu        sync.RWMutex
	listening bool
	recentOps []OperationLog
}

// AttachDB attaches a PostgreSQL database so KMIP operation counts and recent
// operation logs are shared cluster-wide across all HA replicas.
func (s *Server) AttachDB(db *pg.DB) {
	if db == nil {
		return
	}
	_, _ = db.Exec(`
		CREATE TABLE IF NOT EXISTS kmip_operations (
			id BIGSERIAL PRIMARY KEY,
			timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			client TEXT NOT NULL DEFAULT '',
			operation TEXT NOT NULL DEFAULT '',
			object_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_kmip_operations_id_desc ON kmip_operations (id DESC);
	`)
	s.mu.Lock()
	s.db = db
	s.mu.Unlock()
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
	db := s.db
	listening := s.listening
	ln := s.listener
	localRecent := make([]OperationLog, len(s.recentOps))
	for i := range s.recentOps {
		localRecent[len(s.recentOps)-1-i] = s.recentOps[i]
	}
	s.mu.RUnlock()

	total := s.totalOps.Load()
	recent := localRecent

	if db != nil {
		if cnt, err := db.Model((*kmipOperationRow)(nil)).Count(); err == nil {
			total = int64(cnt)
		}
		var rows []kmipOperationRow
		if err := db.Model(&rows).Order("id DESC").Limit(50).Select(); err == nil {
			recent = make([]OperationLog, 0, len(rows))
			for _, r := range rows {
				recent = append(recent, OperationLog{
					Timestamp: r.Timestamp,
					Client:    r.Client,
					Operation: r.Operation,
					ObjectID:  r.ObjectID,
					Status:    r.Status,
				})
			}
		}
	}

	addr := s.cfg.Addr
	if ln != nil {
		addr = ln.Addr().String()
	}

	return ServerStatus{
		Enabled:         true,
		Listening:       listening,
		Address:         addr,
		Protocol:        "OASIS KMIP 1.4 / 2.1 (TTLV over TLS/mTLS)",
		ActiveSessions:  s.activeSessions.Load(),
		TotalOperations: total,
		SupportedOps: []string{
			"DiscoverVersions", "Query", "Create", "CreateKeyPair", "Register",
			"Rekey", "Locate", "Get", "GetAttributes", "Activate", "Revoke",
			"Destroy", "Encrypt", "Decrypt", "Sign", "SignatureVerify", "MAC",
		},
		RecentOps: recent,
	}
}

func (s *Server) recordOp(client, op, objID, status string) {
	now := time.Now().UTC()
	s.totalOps.Add(1)
	s.mu.Lock()
	db := s.db
	entry := OperationLog{
		Timestamp: now,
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

	if db != nil {
		row := &kmipOperationRow{
			Timestamp: now,
			Client:    client,
			Operation: op,
			ObjectID:  objID,
			Status:    status,
		}
		_, _ = db.Model(row).Insert()
	}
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
	case KMIPAlgMLKEM768, KMIPAlgVendorMLKEM768:
		return kms.AlgMLKEM768
	case KMIPAlgMLKEM1024, KMIPAlgVendorMLKEM1024:
		return kms.AlgMLKEM1024
	case KMIPAlgX25519MLKEM768, KMIPAlgVendorX25519MLKEM768:
		return kms.AlgX25519MLKEM768
	case KMIPAlgMLDSA65, KMIPAlgVendorMLDSA65:
		return kms.AlgMLDSA65
	case KMIPAlgMLDSA87, KMIPAlgVendorMLDSA87:
		return kms.AlgMLDSA87
	default:
		return kms.AlgAES256GCM
	}
}

func kmsAlgToKMIP(alg string) (uint32, int32) {
	switch alg {
	case kms.AlgAES256GCM:
		return KMIPAlgAES, 256
	case kms.AlgChaCha20Poly1305:
		return KMIPAlgChaCha20, 256
	case kms.AlgHMACSHA256:
		return KMIPAlgHMACSHA256, 256
	case kms.AlgRSA2048:
		return KMIPAlgRSA, 2048
	case kms.AlgRSA4096:
		return KMIPAlgRSA, 4096
	case kms.AlgECDSAP256:
		return KMIPAlgECDSA, 256
	case kms.AlgECDSAP384:
		return KMIPAlgECDSA, 384
	case kms.AlgEd25519:
		return KMIPAlgEd25519, 256
	case kms.AlgMLKEM768:
		return KMIPAlgVendorMLKEM768, 768
	case kms.AlgMLKEM1024:
		return KMIPAlgVendorMLKEM1024, 1024
	case kms.AlgX25519MLKEM768:
		return KMIPAlgVendorX25519MLKEM768, 768
	case kms.AlgMLDSA65:
		return KMIPAlgVendorMLDSA65, 65
	case kms.AlgMLDSA87:
		return KMIPAlgVendorMLDSA87, 87
	default:
		return KMIPAlgAES, 256
	}
}

func kmsKeyUsageMask(key *models.ManagedKey) int32 {
	if key.KeyType == "asymmetric" {
		return 0x00000001 | 0x00000002 // Sign | Verify
	}
	return 0x00000004 | 0x00000008 // Encrypt | Decrypt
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

type kmipTemplateMeta struct {
	Algorithm    string
	Name         string
	BackendID    string
	KeyMode      string
	KeyPolicy    string
	InitialState models.KeyState
	Tags         map[string]string
}

func extractTemplateMeta(payload Item) kmipTemplateMeta {
	var algEnum uint32
	var algName string
	var keyLen int32
	meta := kmipTemplateMeta{}

	inspect := func(container Item) {
		if a, ok := container.Find(TagCryptographicAlgorithm); ok {
			algEnum = a.EnumVal
		}
		if an, ok := container.Find(TagVendorAlgorithmName); ok {
			algName = an.StrVal
		} else if an, ok := container.Find(TagAlgorithmName); ok {
			algName = an.StrVal
		}
		if kl, ok := container.Find(TagCryptographicLength); ok {
			keyLen = kl.IntVal
		}
		if n, ok := container.Find(TagName); ok {
			if nv, ok := n.Find(TagNameValue); ok {
				meta.Name = nv.StrVal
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
						meta.Name = nv.StrVal
					} else if av.StrVal != "" {
						meta.Name = av.StrVal
					}
				case "x-BackendID":
					meta.BackendID = av.StrVal
				case "x-KeyMode":
					meta.KeyMode = av.StrVal
				case "x-KeyPolicy":
					meta.KeyPolicy = av.StrVal
				case "x-InitialState":
					if av.StrVal == string(models.KeyStatePreActive) {
						meta.InitialState = models.KeyStatePreActive
					}
				default:
					if len(an.StrVal) > 6 && an.StrVal[:6] == "x-Tag:" {
						if meta.Tags == nil {
							meta.Tags = make(map[string]string)
						}
						meta.Tags[an.StrVal[6:]] = av.StrVal
					}
				}
			}
		}
	}

	inspect(payload)
	// Support KMIP 1.2/1.4 TemplateAttribute variants and KMIP 2.0/2.1 Attributes
	for _, containerTag := range []uint32{
		TagTemplateAttribute,
		TagCommonTemplateAttribute,
		TagPrivateKeyTemplateAttribute,
		TagPublicKeyTemplateAttribute,
		TagAttributes,
	} {
		if c, ok := payload.Find(containerTag); ok {
			inspect(*c)
		}
	}
	// Also inspect managed object KeyBlocks (used by PyKMIP Register)
	for _, objTag := range []uint32{TagSymmetricKey, TagPrivateKey, TagPublicKey} {
		if obj, ok := payload.Find(objTag); ok {
			if kb, ok := obj.Find(TagKeyBlock); ok {
				inspect(*kb)
			}
		}
	}
	meta.Algorithm = kmipAlgToKMS(algEnum, algName, keyLen)
	return meta
}

func extractAlgAndName(payload Item) (alg string, name string) {
	m := extractTemplateMeta(payload)
	return m.Algorithm, m.Name
}

func kmipOpToKMSAction(op uint32) (action string, needsAuth bool) {
	switch op {
	case OpDiscoverVersions, OpQuery:
		return "", false
	case OpCreate, OpCreateKeyPair, OpRegister:
		return "create", true
	case OpLocate:
		return "list", true
	case OpGet, OpGetAttributes, OpGetAttributeList:
		return "read", true
	case OpEncrypt:
		return "encrypt", true
	case OpDecrypt:
		return "decrypt", true
	case OpSign, OpMAC:
		return "sign", true
	case OpSignatureVerify:
		return "verify", true
	case OpRekey:
		return "rotate", true
	case OpActivate, OpRevoke:
		return "update", true
	case OpDestroy:
		return "delete", true
	default:
		return "admin", true
	}
}

func (s *Server) dispatchOp(clientID string, op uint32, payload Item) Item {
	if s.cfg.IsEnabled != nil && !s.cfg.IsEnabled() {
		s.recordOp(clientID, fmt.Sprintf("Op(0x%x)", op), "", "Disabled")
		return errBatchItem(op, ReasonPermissionDenied, "KMIP module is disabled by administrator")
	}
	if op != OpDiscoverVersions && op != OpQuery {
		if (s.cfg.IsSealed != nil && s.cfg.IsSealed()) || (s.kms != nil && s.kms.IsSealed()) {
			s.recordOp(clientID, fmt.Sprintf("Op(0x%x)", op), "", "Sealed")
			return errBatchItem(op, ReasonPermissionDenied, "CryptKeeper is sealed")
		}
		if s.cfg.Authorize != nil {
			if action, needsAuth := kmipOpToKMSAction(op); needsAuth {
				// Raw key export via OpGet requires privileged "export" action; X.509 public-key-only stays "read".
				if op == OpGet {
					if kf, ok := payload.Find(TagKeyFormatType); !ok || kf.EnumVal != KeyFormatX509 {
						action = "export"
					}
				}
				resource := "*"
				if uid, ok := payload.Find(TagUniqueIdentifier); ok && uid.StrVal != "" {
					resource = uid.StrVal
					if s.kms != nil {
						if k, err := s.kms.GetKey(uid.StrVal); err == nil && k != nil && k.Name != "" {
							resource = k.Name
						}
					}
				} else if meta := extractTemplateMeta(payload); meta.Name != "" {
					resource = meta.Name
				}
				if err := s.cfg.Authorize(clientID, action, resource); err != nil {
					s.recordOp(clientID, fmt.Sprintf("Op(0x%x)", op), resource, "Denied")
					return errBatchItem(op, ReasonPermissionDenied, err.Error())
				}
			}
		}
	}
	switch op {
	case OpDiscoverVersions:
		s.recordOp(clientID, "DiscoverVersions", "", "Success")
		supported := [][2]int32{{2, 1}, {2, 0}, {1, 4}, {1, 3}, {1, 2}}
		requested := payload.FindAll(TagProtocolVersion)
		var out []Item
		if len(requested) == 0 {
			for _, v := range supported {
				out = append(out, Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, v[0]), Int(TagProtocolVersionMinor, v[1])))
			}
		} else {
			reqSet := make(map[[2]int32]bool, len(requested))
			for _, r := range requested {
				maj, _ := r.Find(TagProtocolVersionMajor)
				min, _ := r.Find(TagProtocolVersionMinor)
				if maj != nil && min != nil {
					reqSet[[2]int32{maj.IntVal, min.IntVal}] = true
				}
			}
			for _, v := range supported {
				if reqSet[v] {
					out = append(out, Struct(TagProtocolVersion, Int(TagProtocolVersionMajor, v[0]), Int(TagProtocolVersionMinor, v[1])))
				}
			}
		}
		return okBatchItem(op, out...)

	case OpQuery:
		s.recordOp(clientID, "Query", "", "Success")
		qFuncs := payload.FindAll(TagQueryFunction)
		wantOps, wantObjs, wantInfo := len(qFuncs) == 0, len(qFuncs) == 0, len(qFuncs) == 0
		for _, qf := range qFuncs {
			switch qf.EnumVal {
			case QueryOperations:
				wantOps = true
			case QueryObjects:
				wantObjs = true
			case QueryServerInformation:
				wantInfo = true
			}
		}
		// Strict OASIS KMIP QueryResponsePayload field order:
		// Operation(s) -> ObjectType(s) -> VendorIdentification -> ServerInformation
		var out []Item
		if wantOps {
			for _, supportedOp := range []uint32{
				OpCreate, OpCreateKeyPair, OpRegister, OpRekey, OpLocate,
				OpGet, OpGetAttributes, OpGetAttributeList,
				OpActivate, OpRevoke, OpDestroy,
				OpQuery, OpDiscoverVersions,
				OpEncrypt, OpDecrypt, OpSign, OpSignatureVerify, OpMAC,
			} {
				out = append(out, Enum(TagOperation, supportedOp))
			}
		}
		if wantObjs {
			out = append(out,
				Enum(TagObjectType, ObjSymmetricKey),
				Enum(TagObjectType, ObjPublicKey),
				Enum(TagObjectType, ObjPrivateKey),
			)
		}
		if wantInfo {
			out = append(out,
				Text(TagVendorIdentification, "CryptKeeper PQC KMaaS / KMIP Server"),
				Struct(TagServerInformation,
					Text(TagServerName, "cryptkeeper-kmip"),
				),
			)
		}
		return okBatchItem(op, out...)

	case OpCreate:
		meta := extractTemplateMeta(payload)
		if s.cfg.ValidateKeyCreation != nil {
			if err := s.cfg.ValidateKeyCreation(meta.Algorithm, meta.Tags); err != nil {
				s.recordOp(clientID, "Create", meta.Name, "Denied")
				return errBatchItem(op, ReasonPermissionDenied, err.Error())
			}
		}
		key, err := s.kms.CreateKey(kms.CreateKeyRequest{
			Name:         meta.Name,
			Algorithm:    meta.Algorithm,
			BackendID:    meta.BackendID,
			KeyMode:      meta.KeyMode,
			KeyPolicy:    meta.KeyPolicy,
			InitialState: meta.InitialState,
			Tags:         meta.Tags,
			Origin:       "kmip",
			CreatedBy:    "kmip:" + clientID,
		})
		if err != nil {
			s.recordOp(clientID, "Create", meta.Name, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "Create", key.ID, "Success")
		out := []Item{
			Enum(TagObjectType, ObjSymmetricKey),
			Text(TagUniqueIdentifier, key.ID),
		}
		if key.ExternalRef != "" {
			out = append(out, Struct(TagTemplateAttribute,
				Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyURI"), Text(TagAttributeValue, key.ExternalRef)),
				Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyID"), Text(TagAttributeValue, key.ExternalKeyID)),
				Struct(TagAttribute, Text(TagAttributeName, "x-CloudProvider"), Text(TagAttributeValue, key.BackendType)),
				Struct(TagAttribute, Text(TagAttributeName, "x-KeyMode"), Text(TagAttributeValue, key.KeyMode)),
			))
		}
		return okBatchItem(op, out...)

	case OpCreateKeyPair:
		meta := extractTemplateMeta(payload)
		if meta.Algorithm == kms.AlgAES256GCM {
			meta.Algorithm = kms.AlgMLDSA65 // Default keypair to PQC ML-DSA-65 if unspecified
		}
		if s.cfg.ValidateKeyCreation != nil {
			if err := s.cfg.ValidateKeyCreation(meta.Algorithm, meta.Tags); err != nil {
				s.recordOp(clientID, "CreateKeyPair", meta.Name, "Denied")
				return errBatchItem(op, ReasonPermissionDenied, err.Error())
			}
		}
		key, err := s.kms.CreateKey(kms.CreateKeyRequest{
			Name:         meta.Name,
			Algorithm:    meta.Algorithm,
			BackendID:    meta.BackendID,
			KeyMode:      meta.KeyMode,
			KeyPolicy:    meta.KeyPolicy,
			InitialState: meta.InitialState,
			Tags:         meta.Tags,
			Origin:       "kmip",
			CreatedBy:    "kmip:" + clientID,
		})
		if err != nil {
			s.recordOp(clientID, "CreateKeyPair", meta.Name, "Failed")
			return errBatchItem(op, ReasonGeneralFailure, err.Error())
		}
		s.recordOp(clientID, "CreateKeyPair", key.ID, "Success")
		out := []Item{
			Text(TagPrivateKeyUniqueID, key.ID),
			Text(TagPublicKeyUniqueID, key.ID),
		}
		if key.ExternalRef != "" {
			out = append(out, Struct(TagPrivateKeyTemplateAttribute,
				Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyURI"), Text(TagAttributeValue, key.ExternalRef)),
				Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyID"), Text(TagAttributeValue, key.ExternalKeyID)),
				Struct(TagAttribute, Text(TagAttributeName, "x-CloudProvider"), Text(TagAttributeValue, key.BackendType)),
				Struct(TagAttribute, Text(TagAttributeName, "x-KeyMode"), Text(TagAttributeValue, key.KeyMode)),
			))
		}
		return okBatchItem(op, out...)

	case OpRegister:
		alg, name := extractAlgAndName(payload)
		if s.cfg.ValidateKeyCreation != nil {
			if err := s.cfg.ValidateKeyCreation(alg, nil); err != nil {
				s.recordOp(clientID, "Register", name, "Denied")
				return errBatchItem(op, ReasonPermissionDenied, err.Error())
			}
		}
		var rawMat []byte
		if km, ok := payload.Find(TagKeyMaterial); ok {
			rawMat = km.BytesVal
		} else {
			for _, objTag := range []uint32{TagSymmetricKey, TagPrivateKey, TagPublicKey} {
				if obj, ok := payload.Find(objTag); ok {
					if kb, ok := obj.Find(TagKeyBlock); ok {
						if kv, ok := kb.Find(TagKeyValue); ok {
							if km, ok := kv.Find(TagKeyMaterial); ok {
								rawMat = km.BytesVal
								break
							}
						}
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
		// If caller explicitly requests X.509 SubjectPublicKeyInfo, return only the public key
		// without ever unwrapping private key material (used by PKCS#11 / OpenSSL pkcs11-provider).
		if kft, ok := payload.Find(TagKeyFormatType); ok && kft.EnumVal == KeyFormatX509 {
			pubKey, key, err := s.kms.GetPublicKey(uid.StrVal)
			if err != nil {
				s.recordOp(clientID, "Get", uid.StrVal, "Failed")
				return errBatchItem(op, ReasonItemNotFound, err.Error())
			}
			if len(pubKey) == 0 {
				s.recordOp(clientID, "Get", key.ID, "Failed")
				return errBatchItem(op, ReasonOperationNotSupported, "key has no public key material")
			}
			spki := pubKey
			if key.Algorithm == kms.AlgEd25519 && len(pubKey) == ed25519.PublicKeySize {
				if der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pubKey)); err == nil {
					spki = der
				}
			}
			algEnum, bitLen := kmsAlgToKMIP(key.Algorithm)
			keyBlockChildren := []Item{
				Enum(TagKeyFormatType, KeyFormatX509),
				Struct(TagKeyValue, Bytes(TagKeyMaterial, spki)),
				Enum(TagCryptographicAlgorithm, algEnum),
				Int(TagCryptographicLength, bitLen),
			}
			s.recordOp(clientID, "Get", key.ID, "Success")
			return okBatchItem(op,
				Enum(TagObjectType, ObjPublicKey),
				Text(TagUniqueIdentifier, key.ID),
				Struct(TagPublicKey, Struct(TagKeyBlock, keyBlockChildren...)),
			)
		}
		mat, _, key, err := s.kms.ExportRawMaterial(uid.StrVal)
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
		algEnum, bitLen := kmsAlgToKMIP(key.Algorithm)
		// Strict OASIS §2.1.3 KeyBlock order:
		// KeyFormatType (mandatory) -> KeyValue -> CryptographicAlgorithm -> CryptographicLength
		keyBlockChildren := []Item{
			Enum(TagKeyFormatType, KeyFormatRaw),
			Struct(TagKeyValue, Bytes(TagKeyMaterial, mat)),
			Enum(TagCryptographicAlgorithm, algEnum),
			Int(TagCryptographicLength, bitLen),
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
		objType := ObjSymmetricKey
		if key.KeyType == "asymmetric" || key.KeyType == "kem" {
			objType = ObjPrivateKey
		}
		algEnum, bitLen := kmsAlgToKMIP(key.Algorithm)

		requestedNames := make(map[string]bool)
		for _, an := range payload.FindAll(TagAttributeName) {
			requestedNames[an.StrVal] = true
		}
		want := func(attrName string) bool {
			return len(requestedNames) == 0 || requestedNames[attrName]
		}

		allAttrs := []struct {
			name string
			item Item
		}{
			{"Unique Identifier", Struct(TagAttribute, Text(TagAttributeName, "Unique Identifier"), Text(TagAttributeValue, key.ID))},
			{"Object Type", Struct(TagAttribute, Text(TagAttributeName, "Object Type"), Enum(TagAttributeValue, objType))},
			{"Cryptographic Algorithm", Struct(TagAttribute, Text(TagAttributeName, "Cryptographic Algorithm"), Enum(TagAttributeValue, algEnum))},
			{"Cryptographic Length", Struct(TagAttribute, Text(TagAttributeName, "Cryptographic Length"), Int(TagAttributeValue, bitLen))},
			{"Cryptographic Usage Mask", Struct(TagAttribute, Text(TagAttributeName, "Cryptographic Usage Mask"), Int(TagAttributeValue, kmsKeyUsageMask(key)))},
			{"Name", Struct(TagAttribute, Text(TagAttributeName, "Name"), Struct(TagAttributeValue, Text(TagNameValue, key.Name), Enum(TagNameType, NameTypeUninterpretedTextString)))},
			{"State", Struct(TagAttribute, Text(TagAttributeName, "State"), Enum(TagAttributeValue, kmsStateToKMIP(key.State)))},
			{"x-PostQuantum", Struct(TagAttribute, Text(TagAttributeName, "x-PostQuantum"), Bool(TagAttributeValue, key.IsPQC))},
			{"x-AlgorithmName", Struct(TagAttribute, Text(TagAttributeName, "x-AlgorithmName"), Text(TagAttributeValue, key.Algorithm))},
			{"x-Version", Struct(TagAttribute, Text(TagAttributeName, "x-Version"), Int(TagAttributeValue, int32(key.CurrentVersion)))},
			{"x-BackendID", Struct(TagAttribute, Text(TagAttributeName, "x-BackendID"), Text(TagAttributeValue, key.BackendID))},
			{"x-CloudProvider", Struct(TagAttribute, Text(TagAttributeName, "x-CloudProvider"), Text(TagAttributeValue, key.BackendType))},
			{"x-KeyMode", Struct(TagAttribute, Text(TagAttributeName, "x-KeyMode"), Text(TagAttributeValue, key.KeyMode))},
			{"x-ExternalKeyURI", Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyURI"), Text(TagAttributeValue, key.ExternalRef))},
			{"x-ExternalKeyID", Struct(TagAttribute, Text(TagAttributeName, "x-ExternalKeyID"), Text(TagAttributeValue, key.ExternalKeyID))},
			{"x-ExternalAlias", Struct(TagAttribute, Text(TagAttributeName, "x-ExternalAlias"), Text(TagAttributeValue, key.ExternalAlias))},
			{"x-CloudRegion", Struct(TagAttribute, Text(TagAttributeName, "x-CloudRegion"), Text(TagAttributeValue, key.CloudRegion))},
		}

		out := []Item{Text(TagUniqueIdentifier, key.ID)}
		for _, a := range allAttrs {
			if want(a.name) {
				out = append(out, a.item)
			}
		}
		s.recordOp(clientID, "GetAttributes", key.ID, "Success")
		return okBatchItem(op, out...)

	case OpGetAttributeList:
		uid, ok := payload.Find(TagUniqueIdentifier)
		if !ok {
			return errBatchItem(op, ReasonInvalidMessage, "missing UniqueIdentifier")
		}
		key, err := s.kms.GetKey(uid.StrVal)
		if err != nil {
			s.recordOp(clientID, "GetAttributeList", uid.StrVal, "Failed")
			return errBatchItem(op, ReasonItemNotFound, err.Error())
		}
		s.recordOp(clientID, "GetAttributeList", key.ID, "Success")
		return okBatchItem(op,
			Text(TagUniqueIdentifier, key.ID),
			Text(TagAttributeName, "Unique Identifier"),
			Text(TagAttributeName, "Object Type"),
			Text(TagAttributeName, "Cryptographic Algorithm"),
			Text(TagAttributeName, "Cryptographic Length"),
			Text(TagAttributeName, "Cryptographic Usage Mask"),
			Text(TagAttributeName, "Name"),
			Text(TagAttributeName, "State"),
			Text(TagAttributeName, "x-PostQuantum"),
			Text(TagAttributeName, "x-AlgorithmName"),
			Text(TagAttributeName, "x-Version"),
			Text(TagAttributeName, "x-BackendID"),
			Text(TagAttributeName, "x-CloudProvider"),
			Text(TagAttributeName, "x-KeyMode"),
			Text(TagAttributeName, "x-ExternalKeyURI"),
			Text(TagAttributeName, "x-ExternalKeyID"),
			Text(TagAttributeName, "x-ExternalAlias"),
			Text(TagAttributeName, "x-CloudRegion"),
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
		targetState := models.KeyStateDeactivated
		if rr, ok := payload.Find(TagRevocationReason); ok {
			if rc, ok := rr.Find(TagRevocationReasonCode); ok {
				if rc.EnumVal == RevocationKeyCompromise || rc.EnumVal == RevocationCACompromise {
					targetState = models.KeyStateCompromised
				}
			}
		}
		if _, err := s.kms.SetKeyState(uid.StrVal, targetState, "kmip:"+clientID); err != nil {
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
		if cp, hasParams := payload.Find(TagCryptographicParameters); hasParams {
			params := parseCipherParams(*cp, payload)
			ct, iv, tag, _, err := s.kms.EncryptRaw(uid.StrVal, data.BytesVal, params)
			if err != nil {
				s.recordOp(clientID, "Encrypt", uid.StrVal, "Failed")
				return errBatchItem(op, ReasonGeneralFailure, err.Error())
			}
			s.recordOp(clientID, "Encrypt", uid.StrVal, "Success")
			out := []Item{
				Text(TagUniqueIdentifier, uid.StrVal),
				Bytes(TagData, ct),
			}
			if len(iv) > 0 {
				out = append(out, Bytes(TagIVCounterNonce, iv))
			}
			if len(tag) > 0 {
				out = append(out, Bytes(TagAuthenticatedEncryptionTag, tag))
			}
			return okBatchItem(op, out...)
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
		if cp, hasParams := payload.Find(TagCryptographicParameters); hasParams {
			params := parseCipherParams(*cp, payload)
			var iv, tag []byte
			if ivItem, ok := payload.Find(TagIVCounterNonce); ok {
				iv = ivItem.BytesVal
			}
			if tagItem, ok := payload.Find(TagAuthenticatedEncryptionTag); ok {
				tag = tagItem.BytesVal
			}
			pt, err := s.kms.DecryptRaw(uid.StrVal, data.BytesVal, iv, tag, params)
			if err != nil {
				s.recordOp(clientID, "Decrypt", uid.StrVal, "Failed")
				return errBatchItem(op, ReasonGeneralFailure, err.Error())
			}
			s.recordOp(clientID, "Decrypt", uid.StrVal, "Success")
			return okBatchItem(op,
				Text(TagUniqueIdentifier, uid.StrVal),
				Bytes(TagData, pt),
			)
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
		dataItem, hasData := payload.Find(TagData)
		digestedItem, hasDigested := payload.Find(TagDigestedData)
		if !ok || (!hasData && !hasDigested) {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier and Data (or DigestedData) are required")
		}
		var sig []byte
		var err error
		if cp, hasParams := payload.Find(TagCryptographicParameters); hasParams || hasDigested {
			var sp kms.SignParams
			if hasParams {
				sp = parseSignParams(*cp)
			}
			input := []byte(nil)
			if hasDigested {
				sp.PreHashed = true
				input = digestedItem.BytesVal
			} else {
				input = dataItem.BytesVal
			}
			sig, _, err = s.kms.SignWithParams(uid.StrVal, input, sp)
		} else {
			sig, _, err = s.kms.Sign(uid.StrVal, dataItem.BytesVal)
		}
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
		dataItem, hasData := payload.Find(TagData)
		digestedItem, hasDigested := payload.Find(TagDigestedData)
		sig, ok3 := payload.Find(TagSignatureData)
		if !ok || (!hasData && !hasDigested) || !ok3 {
			return errBatchItem(op, ReasonInvalidMessage, "UniqueIdentifier, Data (or DigestedData), and SignatureData are required")
		}
		var valid bool
		var err error
		if cp, hasParams := payload.Find(TagCryptographicParameters); hasParams || hasDigested {
			var sp kms.SignParams
			if hasParams {
				sp = parseSignParams(*cp)
			}
			input := []byte(nil)
			if hasDigested {
				sp.PreHashed = true
				input = digestedItem.BytesVal
			} else {
				input = dataItem.BytesVal
			}
			valid, err = s.kms.VerifyWithParams(uid.StrVal, input, sig.BytesVal, 0, sp)
		} else {
			valid, err = s.kms.Verify(uid.StrVal, dataItem.BytesVal, sig.BytesVal, 0)
		}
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

func kmipHashToName(e uint32) string {
	switch e {
	case HashAlgSHA256:
		return "SHA-256"
	case HashAlgSHA384:
		return "SHA-384"
	case HashAlgSHA512:
		return "SHA-512"
	default:
		return ""
	}
}

func parseSignParams(cp Item) kms.SignParams {
	var p kms.SignParams
	if h, ok := cp.Find(TagHashingAlgorithm); ok {
		p.Hash = kmipHashToName(h.EnumVal)
	}
	if pad, ok := cp.Find(TagPaddingMethod); ok {
		switch pad.EnumVal {
		case PaddingMethodPKCS1v15:
			p.Padding = "PKCS1v15"
		case PaddingMethodPSS:
			p.Padding = "PSS"
		case PaddingMethodNone:
			p.Padding = "NONE"
		}
	}
	if sl, ok := cp.Find(TagSaltLength); ok && sl.IntVal > 0 {
		p.SaltLength = int(sl.IntVal)
	}
	return p
}

func parseCipherParams(cp Item, payload Item) kms.CipherParams {
	var p kms.CipherParams
	if m, ok := cp.Find(TagBlockCipherMode); ok {
		switch m.EnumVal {
		case BlockCipherModeGCM:
			p.Mode = "GCM"
		case BlockCipherModeCBC:
			p.Mode = "CBC"
		}
	}
	if pad, ok := cp.Find(TagPaddingMethod); ok {
		switch pad.EnumVal {
		case PaddingMethodPKCS5:
			p.Padding = "PKCS5"
		case PaddingMethodOAEP:
			p.Padding = "OAEP"
			if p.Mode == "" {
				p.Mode = "OAEP"
			}
		}
	}
	if h, ok := cp.Find(TagHashingAlgorithm); ok {
		p.Hash = kmipHashToName(h.EnumVal)
	}
	if tl, ok := cp.Find(TagTagLength); ok && tl.IntVal > 0 {
		p.TagLen = int(tl.IntVal)
	}
	if iv, ok := payload.Find(TagIVCounterNonce); ok {
		p.IV = iv.BytesVal
	}
	if aad, ok := payload.Find(TagAuthenticatedEncryptionAdditionalData); ok {
		p.AAD = aad.BytesVal
	}
	return p
}
