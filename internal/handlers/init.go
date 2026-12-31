package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/cryptkeeperhq/cryptkeeper/internal/crypt"
	"github.com/cryptkeeperhq/cryptkeeper/internal/db"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kmip"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/kms/backends"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
	"github.com/cryptkeeperhq/cryptkeeper/internal/siem"
	"github.com/cryptkeeperhq/cryptkeeper/internal/sync"
	"github.com/cryptkeeperhq/cryptkeeper/internal/transform"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
	"github.com/cryptkeeperhq/cryptkeeper/internal/webhooks"
	"github.com/go-pg/pg/v10"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	AccessLevelList   = "list"
	AccessLevelRead   = "read"
	AccessLevelCreate = "create"
	AccessLevelUpdate = "update"
	AccessLevelDelete = "delete"
	AccessLevelOwner  = "owner"
)

type Handler struct {
	DB             *pg.DB
	Config         config.Config
	CryptoOps      crypt.CryptographicOperations
	WAL            *wal.WAL
	KMS            *kms.Service
	PKI            *pki.Service
	ACME           *pki.ACMEEngine
	Transform      *transform.Service
	SyncManager    *sync.Manager
	Cluster        cluster.Coordinator
	KMIP           *kmip.Server
	kmipCertMgr    *kmipCertManager
	Features       *FeatureManager
	Policies       *PolicyManager
	Webhooks       *webhooks.Dispatcher
	JWTKey         []byte
	masterMaterial []byte
}

func Init(config *config.Config) *Handler {

	// Initialize Crypto Operations Software, HSM, or Zero-Disk-Key Sealed Barrier
	var cryptOps crypt.CryptographicOperations
	var err error
	if config.Security.ZeroDiskKey {
		cryptOps = crypt.NewSealedTinkOps()
		config.Logger.Info("Zero-Disk-Key Boot enabled: no cleartext master.key read or written on disk")
	} else {
		cryptOps, err = crypt.New(config, "software")
		if err != nil {
			log.Fatalf("Failed to initialize cryptographic operations: %v", err)
		}
		config.Logger.Debug("Crypto Initialized...")
	}

	// Initialize Postgres DB
	db := db.Init(config)
	// defer db.Close()
	config.Logger.Debug(fmt.Sprintf("Connected to database [%s] on [%s:%d]", config.Database.Name, config.Database.Host, config.Database.Port))

	// Initialize encrypted Write-Ahead Log (WAL)
	var masterMaterial []byte
	if !config.Security.ZeroDiskKey {
		var readErr error
		masterMaterial, readErr = os.ReadFile("master.key")
		if readErr != nil || len(masterMaterial) == 0 {
			masterMaterial = []byte(config.Server.JWTKey)
		}
	}
	walSeed := masterMaterial
	if len(walSeed) == 0 {
		walSeed = []byte(config.Server.JWTKey)
	}

	var walLog *wal.WAL
	if config.WAL.Enabled {
		walKey := wal.DeriveKey(walSeed)
		walLog, err = wal.Open(config.WAL.Dir, walKey)
		if err != nil {
			log.Fatalf("Failed to initialize WAL in %s: %v", config.WAL.Dir, err)
		}
		config.Logger.Info("Encrypted Write-Ahead Log initialized", "dir", config.WAL.Dir, "lsn", walLog.Status().CurrentLSN)
		if config.WAL.AnchorFile != "" || config.WAL.AnchorWebhookURL != "" {
			walLog.SetAnchorConfig(wal.AnchorConfig{
				FilePath:   config.WAL.AnchorFile,
				WebhookURL: config.WAL.AnchorWebhookURL,
			})
			config.Logger.Info("External WAL head anchoring enabled", "anchor_file", config.WAL.AnchorFile != "", "anchor_webhook", config.WAL.AnchorWebhookURL != "")
		}
	}

	// Initialize Unified KMaaS + PQC Service
	kmsSvc, err := kms.NewService(&kms.PostgresStore{DB: db}, walLog, kms.DeriveBarrierKey(masterMaterial))
	if err != nil {
		log.Fatalf("Failed to initialize KMS service: %v", err)
	}

	// Reload persisted custom Key Backends (SoftHSM, AWS KMS, Azure Key Vault/HSM, GCP KMS)
	var savedBackends []models.KeyBackendRecord
	if err := db.Model(&savedBackends).Select(); err == nil {
		for _, rec := range savedBackends {
			cfgMap, decErr := kmsSvc.DecryptConfig(rec.EncryptedConfig)
			if decErr != nil {
				config.Logger.Warn("Failed to decrypt saved backend config", "backend", rec.Name, "error", decErr)
				continue
			}
			if _, regErr := kmsSvc.Registry().RegisterFromConfig(rec.ID, rec.Name, backends.BackendType(rec.Type), rec.Description, rec.TenantID, cfgMap); regErr != nil {
				config.Logger.Warn("Failed to register saved backend", "backend", rec.Name, "error", regErr)
			}
		}
	}

	// Initialize PKI Engine (External Root -> Signed Intermediate CAs -> Leaf Issuance & CRL)
	pkiSvc, err := pki.NewService(&pki.PostgresStore{DB: db}, walLog, pki.DerivePKIBarrierKey(masterMaterial))
	if err != nil {
		log.Fatalf("Failed to initialize PKI service: %v", err)
	}
	acmeEngine := pki.NewACMEEngine(pkiSvc)
	acmeEngine.AttachDB(db)

	// Initialize Transform Engine (FPE, Masking, Tokenization built on KMS keys)
	transformSvc := transform.NewService(&transform.PostgresStore{DB: db}, kmsSvc, walLog)

	// Initialize Pluggable Cluster Coordinator (PostgreSQL Leases + LISTEN/NOTIFY)
	coord := cluster.NewPostgresCoordinator(db, fmt.Sprintf("%s:%d", config.Server.Host, config.Server.Port), config.Logger)
	if err := coord.Start(); err != nil {
		config.Logger.Warn("Cluster coordinator start failed (continuing standalone)", "error", err)
	}
	if walLog != nil {
		if err := walLog.AttachDB(db, coord.NodeID()); err != nil {
			config.Logger.Warn("Failed to attach cluster-wide PostgreSQL WAL; continuing with node-local disk WAL", "error", err)
		} else {
			config.Logger.Info("Cluster-wide PostgreSQL Encrypted WAL active", "node_id", coord.NodeID(), "lsn", walLog.Status().CurrentLSN)
		}
	}
	// Reload custom KMS backends from PostgreSQL on any registry miss (covers both HTTP and KMIP in HA)
	kmsSvc.SetBackendSyncHook(func() {
		var recs []models.KeyBackendRecord
		if err := db.Model(&recs).Select(); err == nil {
			for _, rec := range recs {
				if cfgMap, decErr := kmsSvc.DecryptConfig(rec.EncryptedConfig); decErr == nil {
					_, _ = kmsSvc.Registry().RegisterFromConfig(rec.ID, rec.Name, backends.BackendType(rec.Type), rec.Description, rec.TenantID, cfgMap)
				}
			}
		}
	})

	// Initialize Admin Control Plane feature toggles & governance policies (persisted in PostgreSQL + cluster-synced)
	features := NewFeatureManager(db)
	policies := NewPolicyManager(db)
	kmsSvc.SetQuorumDestroyEnforced(func() bool { return features.IsEnabled("quorum_destroy") })

	// Enforce case-insensitive unique usernames at the DB level
	_, _ = db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username))`)
	initWorkloadTrustTable(db)
	initDynamicDBTables(db)

	// Initialize KMIP dynamic TLS certificate manager (hot-swaps on Sub-CA activation/changes)
	kmipCertMgr := newKMIPCertManager(config, pkiSvc)

	webhookDisp := webhooks.NewDispatcher(db)
	if walLog != nil {
		walLog.SetOnAppend(func(rec wal.EntrySummary) {
			if features.IsEnabled("siem") {
				siem.GlobalStreamer.ForwardAsync(rec)
			}
		})
	}

	// Initialize Event-Driven External Secrets Sync Manager (leader-only 5m reconciliation loop)
	syncMgr := sync.NewManager(db, kmsSvc, cryptOps, walLog, config.Logger)
	syncMgr.SetLeaderCheck(coord.IsLeader)

	matCopy := make([]byte, len(masterMaterial))
	copy(matCopy, masterMaterial)
	h := &Handler{
		DB:             db,
		Config:         *config,
		CryptoOps:      cryptOps,
		WAL:            walLog,
		KMS:            kmsSvc,
		PKI:            pkiSvc,
		ACME:           acmeEngine,
		Transform:      transformSvc,
		SyncManager:    syncMgr,
		Cluster:        coord,
		kmipCertMgr:    kmipCertMgr,
		Features:       features,
		Policies:       policies,
		Webhooks:       webhookDisp,
		JWTKey:         []byte(config.Server.JWTKey),
		masterMaterial: matCopy,
	}

	// Load persisted Shamir seal state (survives pod restarts); honor zero_disk_key / start_sealed modes
	initSealStore(db, h)
	if (config.Security.ZeroDiskKey || config.Security.StartSealed) && !h.IsSealed() {
		vaultSeal.mu.Lock()
		vaultSeal.sealed = true
		vaultSeal.mu.Unlock()
		h.applyLocalSeal()
	}
	if h.IsSealed() {
		if h.tryAutoUnseal() {
			config.Logger.Info("CryptKeeper auto-unsealed via configured KMS/HSM backend")
		} else {
			config.Logger.Info("CryptKeeper started in sealed mode; awaiting Shamir/Auto-Unseal")
		}
	}

	// Start leader-only dynamic DB credential lease reaper
	h.StartDynamicDBLeaseReaper(coord.IsLeader)

	// Reload or remove custom KMS backends, features, PKI certs, and seal state when another node broadcasts a change
	coord.Subscribe(func(ev cluster.Event) {
		switch ev.Type {
		case "backend_reload":
			var recs []models.KeyBackendRecord
			if err := db.Model(&recs).Select(); err == nil {
				for _, rec := range recs {
					if cfgMap, decErr := kmsSvc.DecryptConfig(rec.EncryptedConfig); decErr == nil {
						_, _ = kmsSvc.Registry().RegisterFromConfig(rec.ID, rec.Name, backends.BackendType(rec.Type), rec.Description, rec.TenantID, cfgMap)
					}
				}
			}
		case "backend_deleted":
			if ev.Resource != "" {
				_ = kmsSvc.Registry().Delete(ev.Resource)
			}
		case "alert_webhook_updated":
			kms.GlobalAlertManager.SetWebhookURL(ev.Resource)
		case "pki_ca_changed":
			kmipCertMgr.Invalidate()
		case "features_updated":
			features.Reload()
		case "policy_updated":
			policies.Reload()
		case "vault_sealed":
			vaultSeal.mu.Lock()
			vaultSeal.sealed = true
			vaultSeal.mu.Unlock()
			h.applyLocalSeal()
		}
	})

	// Initialize OASIS KMIP 1.2–2.1 Server (strict mTLS + deny-by-default RBAC + seal & feature guards)
	if config.KMIP.Enabled {
		kmipCfg := kmip.ServerConfig{
			Addr:             fmt.Sprintf("%s:%d", config.KMIP.Host, config.KMIP.Port),
			CertFile:         config.KMIP.CertFile,
			KeyFile:          config.KMIP.KeyFile,
			CAFile:           config.KMIP.CaFile,
			RequireClient:    config.KMIP.RequireClientCert,
			VerifyClientCert: pkiSvc.VerifyClientCertChain,
			TLSConfig:        buildKMIPTLSConfig(config, pkiSvc, kmipCertMgr),
			IsSealed:            h.IsSealed,
			IsEnabled:           func() bool { return features.IsEnabled("kmip") },
			ValidateKeyCreation: policies.ValidateKeyCreation,
			Authorize: func(clientCN, action, resource string) error {
				if clientCN == "" {
					return fmt.Errorf("kmip: client certificate CN required for authorization")
				}
				if !h.hasResourcePermission(clientCN, "kms", action, resource) {
					return fmt.Errorf("kmip: client %q denied %s on %q by RBAC policy", clientCN, action, resource)
				}
				return nil
			},
		}
		config.Logger.Info("KMIP server TLS configured with dynamic certificate hot-swap and RBAC", "tls_mode", config.KMIP.TLSMode)
		h.KMIP = kmip.NewServer(kmipCfg, kmsSvc, walLog, config.Logger)
		h.KMIP.AttachDB(db)
	}

	// Leader-Only Automated Key Rotation Scheduler (checks every 60s)
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if h.Cluster == nil || h.Cluster.IsLeader() {
				h.KMS.RunScheduledRotations()
			}
		}
	}()

	return h
}

// TLSAuthMiddleware is a middleware to handle TLS authentication
func TLSAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			clientCerts := r.TLS.PeerCertificates
			if len(clientCerts) > 0 {
				clientCert := clientCerts[0] // Get the first client certificate
				// Log the subject and serial number of the client certificate
				log.Printf("Client Certificate Subject: %s, Serial Number: %s", clientCert.Subject.String(), clientCert.SerialNumber.String())
			} else {
				log.Println("No client certificate provided")
				// http.Error(w, "Client certificate required", http.StatusUnauthorized)
				// return
			}
		}

		// Call the next handler in the chain
		next.ServeHTTP(w, r)
	})
}

// Helper functions
func respondWithJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func respondWithError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func respondWithOK(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"msg": "OK"}`))
}

func respondDenied(w http.ResponseWriter) {
	http.Error(w, "Access Denied", http.StatusForbidden)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return err
	}
	return nil
}

func (h *Handler) NewHandler() *mux.Router {

	r := mux.NewRouter()

	r.Handle("/metrics", promhttp.Handler())
	r.HandleFunc("/healthz", h.Healthz).Methods("GET")
	r.HandleFunc("/readyz", h.Readyz).Methods("GET")

	router := r.PathPrefix("/api").Subrouter()

	// Built-in RFC 8555 ACME v2 (JWS+EAB for cert-manager/certbot/lego, or Bearer token for cryptkeeper-agent)
	acmePublic := router.PathPrefix("/acme").Subrouter()
	acmePublic.Handle("/directory", h.RequireFeature("acme", http.HandlerFunc(h.ACMEDirectory))).Methods("GET")
	acmePublic.Handle("/new-nonce", h.RequireFeature("acme", http.HandlerFunc(h.ACMENewNonce))).Methods("HEAD", "GET")
	acmeEnrol := router.PathPrefix("/acme").Subrouter()
	acmeEnrol.Use(func(next http.Handler) http.Handler { return h.RequireFeature("acme", h.RequireUnsealed(next)) })
	acmeEnrol.Handle("/new-account", http.HandlerFunc(h.ACMENewAccount)).Methods("POST")
	acmeEnrol.Handle("/new-order", http.HandlerFunc(h.ACMENewOrder)).Methods("POST")
	acmeEnrol.Handle("/order/{id}", http.HandlerFunc(h.ACMEGetOrder)).Methods("POST", "GET")
	acmeEnrol.Handle("/authz/{id}", http.HandlerFunc(h.ACMEGetAuthz)).Methods("POST", "GET")
	acmeEnrol.Handle("/finalize/{id}", http.HandlerFunc(h.ACMEFinalizeOrder)).Methods("POST")
	acmeEnrol.Handle("/cert/{id}", http.HandlerFunc(h.ACMEGetCert)).Methods("POST", "GET")

	// Unauthenticated Routers
	router.HandleFunc("/openapi.json", h.OpenAPISpec).Methods("GET")
	router.HandleFunc("/register", h.RegisterUser).Methods("POST")
	router.HandleFunc("/auth/user", h.AuthenticateUser).Methods("POST")
	router.HandleFunc("/auth/workload/login", h.WorkloadLogin).Methods("POST")
	router.HandleFunc("/auth/oidc/providers", h.ListPublicOIDCProviders).Methods("GET")
	router.HandleFunc("/auth/oidc/{id}/login", h.StartOIDCLogin).Methods("GET")
	router.HandleFunc("/auth/oidc/{id}/callback", h.OIDCCallback).Methods("GET")
	router.HandleFunc("/auth/oidc/{id}/exchange", h.ExchangeOIDCToken).Methods("POST")
	router.Handle("/access-shared-link/{linkID}", h.RequireUnsealed(http.HandlerFunc(h.AccessSharedLink))).Methods("GET")

	// Authenticated Routers
	authRouter := router.PathPrefix("").Subrouter()
	authRouter.Use(h.Authenticate)

	// Transit Engine Router (authenticated + unsealed + kms RBAC)
	transitRouter := authRouter.PathPrefix("/transit").Subrouter()
	transitRouter.Use(h.RequireUnsealed)
	transitRouter.Handle("/keys", h.RequirePermission("kms", "list", http.HandlerFunc(h.ListTransitKeys))).Methods("GET")
	transitRouter.Handle("/encrypt", h.RequirePermission("kms", "encrypt", http.HandlerFunc(h.Encrypt))).Methods("POST")
	transitRouter.Handle("/decrypt", h.RequirePermission("kms", "decrypt", http.HandlerFunc(h.Decrypt))).Methods("POST")
	transitRouter.Handle("/sign", h.RequirePermission("kms", "sign", http.HandlerFunc(h.Sign))).Methods("POST")
	transitRouter.Handle("/verify", h.RequirePermission("kms", "verify", http.HandlerFunc(h.Verify))).Methods("POST")
	transitRouter.Handle("/hmac", h.RequirePermission("kms", "sign", http.HandlerFunc(h.Hmac))).Methods("POST")
	transitRouter.Handle("/hmac/verify", h.RequirePermission("kms", "verify", http.HandlerFunc(h.HmacVerify))).Methods("POST")

	// Admin Control Plane (Seal/Unseal & Global Module Feature Toggles — accessible even while sealed)
	sealUnsealRouter := authRouter.PathPrefix("/admin").Subrouter()
	sealUnsealRouter.Handle("/seal/status", http.HandlerFunc(h.SealStatusHandler)).Methods("GET")
	sealUnsealRouter.Handle("/seal/init", h.RequirePermission("system", "admin", http.HandlerFunc(h.InitShamirHandler))).Methods("POST")
	sealUnsealRouter.Handle("/seal", h.RequirePermission("system", "admin", http.HandlerFunc(h.SealHandler))).Methods("POST")
	sealUnsealRouter.Handle("/unseal", h.RequirePermission("system", "admin", http.HandlerFunc(h.UnsealHandler))).Methods("POST")
	sealUnsealRouter.Handle("/features", http.HandlerFunc(h.GetAdminFeatures)).Methods("GET")
	sealUnsealRouter.Handle("/features", h.RequirePermission("system", "admin", http.HandlerFunc(h.UpdateAdminFeatures))).Methods("PUT")
	sealUnsealRouter.Handle("/policies", http.HandlerFunc(h.GetAdminPolicies)).Methods("GET")
	sealUnsealRouter.Handle("/policies", h.RequirePermission("system", "admin", http.HandlerFunc(h.UpdateAdminPolicies))).Methods("PUT")

	// Dual-Control Quorum Approvals & Alert Webhooks
	quorumRouter := authRouter.PathPrefix("/quorum").Subrouter()
	quorumRouter.Use(h.RequireUnsealed)
	quorumRouter.Handle("/requests", h.RequirePermission("kms", "list", http.HandlerFunc(h.ListQuorumRequests))).Methods("GET")
	quorumRouter.Handle("/requests", h.RequirePermission("kms", "update", http.HandlerFunc(h.CreateQuorumRequest))).Methods("POST")
	quorumRouter.Handle("/requests/{id}/approve", h.RequirePermission("system", "admin", http.HandlerFunc(h.ApproveQuorumRequest))).Methods("POST")
	quorumRouter.Handle("/requests/{id}/reject", h.RequirePermission("system", "admin", http.HandlerFunc(h.RejectQuorumRequest))).Methods("POST")

	authRouter.Handle("/alerts/webhook", h.RequirePermission("system", "admin", http.HandlerFunc(h.GetAlertConfig))).Methods("GET")
	authRouter.Handle("/alerts/webhook", h.RequirePermission("system", "admin", http.HandlerFunc(h.SetAlertConfig))).Methods("PUT")

	dashboardRouter := authRouter.PathPrefix("/dashboard").Subrouter()
	dashboardRouter.Handle("/summary", http.HandlerFunc(h.GetDashboardSummary)).Methods("GET")
	dashboardRouter.Handle("/recent-activity", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetRecentActivity))).Methods("GET")

	// Generic endpoints
	authRouter.Handle("/templates", http.HandlerFunc(h.GetTemplates)).Methods("GET")
	authRouter.Handle("/secrets/scan", h.RequirePermission("secret", "read", http.HandlerFunc(h.ScanForSecrets))).Methods("POST")
	authRouter.Handle("/notifications", http.HandlerFunc(h.GetNotifications)).Methods("GET")
	authRouter.Handle("/audit-logs", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetAuditLogs))).Methods("GET")
	authRouter.Handle("/search-secrets", h.RequireUnsealed(h.RequirePermission("secret", "list", http.HandlerFunc(h.SearchSecrets)))).Methods("GET")

	// Write-Ahead Log (WAL), KMIP & Cluster HA endpoints
	walRouter := authRouter.PathPrefix("/wal").Subrouter()
	walRouter.Handle("/status", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetWALStatus))).Methods("GET")
	walRouter.Handle("/anchor", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetWALAnchor))).Methods("GET")
	walRouter.Handle("/verify", h.RequirePermission("audit", "read", http.HandlerFunc(h.VerifyWAL))).Methods("POST")
	walRouter.Handle("/export", h.RequireFeature("siem", h.RequirePermission("audit", "read", http.HandlerFunc(h.ExportWALSIEM)))).Methods("GET")
	authRouter.Handle("/siem/config", h.RequireFeature("siem", h.RequirePermission("system", "admin", http.HandlerFunc(h.GetSIEMConfig)))).Methods("GET")
	authRouter.Handle("/siem/config", h.RequireFeature("siem", h.RequirePermission("system", "admin", http.HandlerFunc(h.SetSIEMConfig)))).Methods("PUT")

	// CMDB Asset Inventory & CycloneDX 1.6 CBOM Export APIs
	invRouter := authRouter.PathPrefix("/inventory/v1").Subrouter()
	invRouter.Handle("/assets", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetCMDBInventory))).Methods("GET")
	invRouter.Handle("/cbom", h.RequirePermission("audit", "read", http.HandlerFunc(h.GetCycloneDXCBOM))).Methods("GET")

	// Signed Event Webhooks
	whRouter := authRouter.PathPrefix("/webhooks").Subrouter()
	whRouter.Use(func(next http.Handler) http.Handler { return h.RequireFeature("webhooks", next) })
	whRouter.Handle("", h.RequirePermission("system", "admin", http.HandlerFunc(h.ListWebhooks))).Methods("GET")
	whRouter.Handle("", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateWebhook))).Methods("POST")
	whRouter.Handle("/deliveries", h.RequirePermission("system", "admin", http.HandlerFunc(h.ListWebhookDeliveries))).Methods("GET")
	whRouter.Handle("/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteWebhook))).Methods("DELETE")
	whRouter.Handle("/{id}/test", h.RequirePermission("system", "admin", http.HandlerFunc(h.TestWebhook))).Methods("POST")
	authRouter.Handle("/kmip/status", h.RequireFeature("kmip", h.RequirePermission("kms", "list", http.HandlerFunc(h.GetKMIPStatus)))).Methods("GET")
	authRouter.Handle("/cluster/status", http.HandlerFunc(h.GetClusterStatus)).Methods("GET")

	// Unified KMaaS + Post-Quantum Cryptography (PQC) endpoints
	kmsRouter := authRouter.PathPrefix("/kms").Subrouter()
	kmsRouter.Use(h.RequireUnsealed)
	kmsRouter.Handle("/algorithms", http.HandlerFunc(h.ListKMSAlgorithms)).Methods("GET")
	kmsRouter.Handle("/backends/catalog", http.HandlerFunc(h.ListBackendCatalog)).Methods("GET")
	kmsRouter.Handle("/backends", h.RequirePermission("kms", "list", http.HandlerFunc(h.ListBackends))).Methods("GET")
	kmsRouter.Handle("/backends", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateBackend))).Methods("POST")
	kmsRouter.Handle("/backends/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.UpdateBackend))).Methods("PUT")
	kmsRouter.Handle("/backends/{id}/test", h.RequirePermission("system", "admin", http.HandlerFunc(h.TestBackend))).Methods("POST")
	kmsRouter.Handle("/backends/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteBackend))).Methods("DELETE")
	kmsRouter.Handle("/keys", http.HandlerFunc(h.ListKMSKeys)).Methods("GET")
	kmsRouter.Handle("/keys", http.HandlerFunc(h.CreateKMSKey)).Methods("POST")
	kmsRouter.Handle("/keys/import", h.RequirePermission("kms", "create", http.HandlerFunc(h.ImportKMSKey))).Methods("POST")
	kmsRouter.Handle("/keys/{id}", http.HandlerFunc(h.GetKMSKey)).Methods("GET")
	kmsRouter.Handle("/keys/{id}/public", http.HandlerFunc(h.GetKMSPublicKey)).Methods("GET")
	kmsRouter.Handle("/keys/{id}/rotate", http.HandlerFunc(h.RotateKMSKey)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/rotation-policy", http.HandlerFunc(h.SetKMSRotationPolicy)).Methods("PUT")
	kmsRouter.Handle("/keys/{id}/tags", http.HandlerFunc(h.UpdateKMSKeyTags)).Methods("PATCH", "PUT")
	kmsRouter.Handle("/keys/{id}/state", http.HandlerFunc(h.UpdateKMSKeyState)).Methods("PUT")
	kmsRouter.Handle("/keys/{id}/encrypt", http.HandlerFunc(h.KMSEncrypt)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/decrypt", http.HandlerFunc(h.KMSDecrypt)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/encapsulate", http.HandlerFunc(h.KMSEncapsulate)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/decapsulate", http.HandlerFunc(h.KMSDecapsulate)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/sign", http.HandlerFunc(h.KMSSign)).Methods("POST")
	kmsRouter.Handle("/keys/{id}/verify", http.HandlerFunc(h.KMSVerify)).Methods("POST")

	// Unified Tenant RBAC & Machine Service Tokens
	accessRouter := authRouter.PathPrefix("/access").Subrouter()
	accessRouter.Handle("/roles", http.HandlerFunc(h.ListRoles)).Methods("GET")
	accessRouter.Handle("/bindings", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListRoleBindings))).Methods("GET")
	accessRouter.Handle("/bindings", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateRoleBinding))).Methods("POST")
	accessRouter.Handle("/bindings/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteRoleBinding))).Methods("DELETE")
	accessRouter.Handle("/tokens", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListServiceTokens))).Methods("GET")
	accessRouter.Handle("/tokens", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateServiceToken))).Methods("POST")
	accessRouter.Handle("/tokens/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.RevokeServiceToken))).Methods("DELETE")
	accessRouter.Handle("/oidc/providers", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListOIDCProviders))).Methods("GET")
	accessRouter.Handle("/oidc/providers", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateOIDCProvider))).Methods("POST")
	accessRouter.Handle("/oidc/providers/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteOIDCProvider))).Methods("DELETE")
	accessRouter.Handle("/workload-rules", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListWorkloadRules))).Methods("GET")
	accessRouter.Handle("/workload-rules", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateWorkloadRule))).Methods("POST")
	accessRouter.Handle("/workload-rules/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteWorkloadRule))).Methods("DELETE")

	// Multi-Tenant Management
	tenantsRouter := authRouter.PathPrefix("/tenants").Subrouter()
	tenantsRouter.Handle("", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListTenants))).Methods("GET")
	tenantsRouter.Handle("", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateTenant))).Methods("POST")

	// Cloud EKM / HYOK (Hold Your Own Key) endpoints
	ekmRouter := authRouter.PathPrefix("/ekm/v1/keys").Subrouter()
	ekmRouter.Use(h.RequireUnsealed)
	ekmRouter.Handle("/{id}/wrap", h.RequirePermission("kms", "encrypt", http.HandlerFunc(h.EKMWrap))).Methods("POST")
	ekmRouter.Handle("/{id}/unwrap", h.RequirePermission("kms", "decrypt", http.HandlerFunc(h.EKMUnwrap))).Methods("POST")

	// Transform Engine (NIST FF1 FPE, Blind Index, Masking, Tokenization, Batch/JSON, LLM Redaction)
	transformRouter := authRouter.PathPrefix("/transform").Subrouter()
	transformRouter.Use(func(next http.Handler) http.Handler { return h.RequireFeature("transform", h.RequireUnsealed(next)) })
	transformRouter.Handle("/templates", http.HandlerFunc(h.ListTransformTemplates)).Methods("GET")
	transformRouter.Handle("/transformations", h.RequirePermission("transform", "list", http.HandlerFunc(h.ListTransformations))).Methods("GET")
	transformRouter.Handle("/transformations", h.RequirePermission("transform", "create", http.HandlerFunc(h.CreateTransformation))).Methods("POST")
	transformRouter.Handle("/transformations/{id}", h.RequirePermission("transform", "delete", http.HandlerFunc(h.DeleteTransformation))).Methods("DELETE")
	transformRouter.Handle("/encode", h.RequirePermission("transform", "encode", http.HandlerFunc(h.TransformEncode))).Methods("POST")
	transformRouter.Handle("/decode", h.RequirePermission("transform", "decode", http.HandlerFunc(h.TransformDecode))).Methods("POST")
	transformRouter.Handle("/batch/encode", h.RequirePermission("transform", "encode", http.HandlerFunc(h.TransformBatchEncode))).Methods("POST")
	transformRouter.Handle("/batch/decode", h.RequirePermission("transform", "decode", http.HandlerFunc(h.TransformBatchDecode))).Methods("POST")
	transformRouter.Handle("/json", h.RequirePermission("transform", "encode", http.HandlerFunc(h.TransformJSON))).Methods("POST")
	transformRouter.Handle("/redact", h.RequirePermission("transform", "encode", http.HandlerFunc(h.TransformRedactText))).Methods("POST")
	transformRouter.Handle("/rehydrate", h.RequirePermission("transform", "decode", http.HandlerFunc(h.TransformRehydrateText))).Methods("POST")

	// Event-Driven External Secrets Sync
	syncRouter := authRouter.PathPrefix("/sync").Subrouter()
	syncRouter.Use(func(next http.Handler) http.Handler { return h.RequireFeature("sync", h.RequireUnsealed(next)) })
	syncRouter.Handle("/rules", h.RequirePermission("secret", "list", http.HandlerFunc(h.ListSyncRules))).Methods("GET")
	syncRouter.Handle("/rules", h.RequirePermission("secret", "update", http.HandlerFunc(h.CreateSyncRule))).Methods("POST")
	syncRouter.Handle("/rules/{id}", h.RequirePermission("secret", "delete", http.HandlerFunc(h.DeleteSyncRule))).Methods("DELETE")
	syncRouter.Handle("/rules/{id}/trigger", h.RequirePermission("secret", "read", http.HandlerFunc(h.TriggerSyncRule))).Methods("POST")

	// User and Group management router (strictly system:admin)
	usersRouter := authRouter.PathPrefix("/users").Subrouter()
	usersRouter.Use(func(next http.Handler) http.Handler { return h.RequirePermission("system", "admin", next) })
	usersRouter.Handle("", http.HandlerFunc(h.ListUsers)).Methods("GET")
	usersRouter.Handle("", http.HandlerFunc(h.CreateUser)).Methods("POST")
	usersRouter.Handle("/{userID}/groups", http.HandlerFunc(h.ListUserGroups)).Methods("GET")

	groupsRouter := authRouter.PathPrefix("/groups").Subrouter()
	groupsRouter.Use(func(next http.Handler) http.Handler { return h.RequirePermission("system", "admin", next) })
	groupsRouter.Handle("", http.HandlerFunc(h.ListGroups)).Methods("GET")
	groupsRouter.Handle("", http.HandlerFunc(h.CreateGroup)).Methods("POST")
	groupsRouter.Handle("/{groupID}/users", http.HandlerFunc(h.ListGroupUsers)).Methods("GET")
	groupsRouter.Handle("/add_user", http.HandlerFunc(h.AddUserToGroup)).Methods("POST")
	groupsRouter.Handle("/remove_user", http.HandlerFunc(h.RemoveUserFromGroup)).Methods("POST")

	// Other APIs
	userRouter := authRouter.PathPrefix("/user").Subrouter()
	userRouter.Handle("/paths", http.HandlerFunc(h.ListUserPaths)).Methods("GET")

	// Path Router
	pathsRouter := authRouter.PathPrefix("/paths").Subrouter()
	pathsRouter.Use(h.RequireUnsealed)
	pathsRouter.Handle("", http.HandlerFunc(h.ListAllPaths)).Methods("GET")
	pathsRouter.Handle("", http.HandlerFunc(h.CreatePath)).Methods("POST")
	pathsRouter.Handle("", http.HandlerFunc(h.UpdatePath)).Methods("PUT")
	pathsRouter.Handle("/{pathID}", http.HandlerFunc(h.GetPath)).Methods("GET")
	pathsRouter.Handle("/{pathID}/tags", h.RequirePermission("secret", "update", http.HandlerFunc(h.UpdatePathTags))).Methods("PATCH", "PUT")
	pathsRouter.Handle("/{pathID}/permissions", http.HandlerFunc(h.GetPathPermissions)).Methods("GET")
	pathsRouter.Handle("/{pathID}/deleted", h.RequirePermission("secret", "delete", http.HandlerFunc(h.GetDeletedSecrets))).Methods("GET")
	pathsRouter.Handle("/{pathID}/deleted/{secretID}/restore", h.RequirePermission("secret", "delete", http.HandlerFunc(h.RestoreDeletedSecret))).Methods("POST")

	// Secrets Router
	secretsRouter := authRouter.PathPrefix("/secrets").Subrouter()
	secretsRouter.Use(h.RequireUnsealed)
	secretsRouter.Handle("", h.CheckPermission(AccessLevelCreate, http.HandlerFunc(h.CreateSecret))).Methods("POST")
	secretsRouter.Handle("", h.CheckPermission(AccessLevelList, http.HandlerFunc(h.GetSecrets))).Methods("GET")
	secretsRouter.Handle("/secret/{id}", http.HandlerFunc(h.GetSecret)).Methods("GET")
	secretsRouter.Handle("/version", h.CheckPermission(AccessLevelRead, http.HandlerFunc(h.GetSecretVersion))).Methods("GET")
	secretsRouter.Handle("/bundle", h.CheckPermission(AccessLevelRead, http.HandlerFunc(h.GetSecretsBundle))).Methods("GET")
	secretsRouter.Handle("/history", h.CheckPermission(AccessLevelList, http.HandlerFunc(h.GetSecretHistory))).Methods("GET")
	secretsRouter.Handle("/lineage", h.CheckPermission(AccessLevelList, http.HandlerFunc(h.GetSecretLineage))).Methods("GET")

	secretsRouter.Handle("/delete", h.CheckPermission(AccessLevelDelete, http.HandlerFunc(h.DeleteSecret))).Methods("DELETE")
	secretsRouter.Handle("/rotate", h.CheckPermission(AccessLevelCreate, http.HandlerFunc(h.RotateSecret))).Methods("POST")
	secretsRouter.Handle("/metadata", h.CheckPermission(AccessLevelUpdate, http.HandlerFunc(h.UpdateSecretMetadata))).Methods("PUT")
	secretsRouter.Handle("/share", h.CheckPermission(AccessLevelRead, http.HandlerFunc(h.CreateSharedLink))).Methods("POST")

	// PKI v2 Engine (External Root -> Signed Intermediates -> KMIP/mTLS/Code-Signing/TLS Issuance & CRL)
	pkiV2Router := authRouter.PathPrefix("/pki/v2").Subrouter()
	pkiV2Router.Use(func(next http.Handler) http.Handler { return h.RequireFeature("pki", h.RequireUnsealed(next)) })
	pkiV2Router.Handle("/profiles", http.HandlerFunc(h.ListPKIProfiles)).Methods("GET")
	pkiV2Router.Handle("/intermediates", h.RequirePermission("pki", "list", http.HandlerFunc(h.ListIntermediates))).Methods("GET")
	pkiV2Router.Handle("/intermediates/csr", h.RequirePermission("pki", "admin", http.HandlerFunc(h.GenerateIntermediateCSR))).Methods("POST")
	pkiV2Router.Handle("/intermediates/import", h.RequirePermission("pki", "admin", http.HandlerFunc(h.ImportIntermediate))).Methods("POST")
	pkiV2Router.Handle("/intermediates/dev", h.RequirePermission("pki", "admin", http.HandlerFunc(h.CreateDevIntermediate))).Methods("POST")
	pkiV2Router.Handle("/intermediates/{id}/activate", h.RequirePermission("pki", "admin", http.HandlerFunc(h.ActivateIntermediate))).Methods("POST")
	pkiV2Router.Handle("/intermediates/{id}/status", h.RequirePermission("pki", "admin", http.HandlerFunc(h.UpdateIntermediateStatus))).Methods("PUT")
	pkiV2Router.Handle("/intermediates/{id}", h.RequirePermission("pki", "admin", http.HandlerFunc(h.DeleteIntermediate))).Methods("DELETE")
	pkiV2Router.Handle("/intermediates/{id}/chain", h.RequirePermission("pki", "read", http.HandlerFunc(h.DownloadIntermediateChain))).Methods("GET")
	pkiV2Router.Handle("/intermediates/{id}/crl", h.RequirePermission("pki", "read", http.HandlerFunc(h.DownloadIntermediateCRL))).Methods("GET")
	pkiV2Router.Handle("/certificates", h.RequirePermission("pki", "list", http.HandlerFunc(h.ListIssuedCertificates))).Methods("GET")
	pkiV2Router.Handle("/certificates/issue", h.RequirePermission("pki", "issue", http.HandlerFunc(h.IssuePKICertificate))).Methods("POST")
	pkiV2Router.Handle("/certificates/{id}/tags", h.RequirePermission("pki", "issue", http.HandlerFunc(h.UpdatePKICertificateTags))).Methods("PATCH", "PUT")
	pkiV2Router.Handle("/certificates/{id}/revoke", h.RequirePermission("pki", "revoke", http.HandlerFunc(h.RevokePKICertificate))).Methods("POST")
	pkiV2Router.Handle("/certificates/{id}/verify-pqc", h.RequirePermission("pki", "read", http.HandlerFunc(h.VerifyPQCCertificate))).Methods("POST")
	pkiV2Router.Handle("/acme/orders", h.RequirePermission("pki", "list", http.HandlerFunc(h.ACMEListOrders))).Methods("GET")
	pkiV2Router.Handle("/acme/eab", h.RequirePermission("pki", "admin", http.HandlerFunc(h.ACMEListEABKeys))).Methods("GET")
	pkiV2Router.Handle("/acme/eab", h.RequirePermission("pki", "admin", http.HandlerFunc(h.ACMECreateEABKey))).Methods("POST")
	pkiV2Router.Handle("/acme/eab/{kid}", h.RequirePermission("pki", "admin", http.HandlerFunc(h.ACMERevokeEABKey))).Methods("DELETE")

	// Dynamic Short-Lived Database Credentials (ephemeral Postgres roles + lease reaper)
	dbCredsRouter := authRouter.PathPrefix("/db").Subrouter()
	dbCredsRouter.Use(h.RequireUnsealed)
	dbCredsRouter.Handle("/roles", h.RequirePermission("secret", "list", http.HandlerFunc(h.ListDynamicDBRoles))).Methods("GET")
	dbCredsRouter.Handle("/roles", h.RequirePermission("system", "admin", http.HandlerFunc(h.CreateDynamicDBRole))).Methods("POST")
	dbCredsRouter.Handle("/roles/{name}", h.RequirePermission("system", "admin", http.HandlerFunc(h.DeleteDynamicDBRole))).Methods("DELETE")
	dbCredsRouter.Handle("/roles/{name}/creds", h.RequirePermission("secret", "read", http.HandlerFunc(h.MintDynamicDBCreds))).Methods("POST")
	dbCredsRouter.Handle("/leases", h.RequirePermission("audit", "read", http.HandlerFunc(h.ListDynamicDBLeases))).Methods("GET")
	dbCredsRouter.Handle("/leases/{id}", h.RequirePermission("system", "admin", http.HandlerFunc(h.RevokeDynamicDBLease))).Methods("DELETE")

	return r
}

// TODO: change this to userName and make things easier
func (h *Handler) logAction(username string, action string, secretID *string, details map[string]interface{}) error {
	resource := action
	if secretID != nil && *secretID != "" {
		resource = *secretID
	}
	if err := h.recordWAL(action, resource, username, details); err != nil {
		return fmt.Errorf("wal fail-closed: %w", err)
	}

	logEntry := models.AuditLog{
		Username:  username,
		Action:    action,
		SecretID:  secretID,
		Details:   details,
		Timestamp: time.Now(),
	}
	_, err := h.DB.Model(&logEntry).Insert()
	return err
}
