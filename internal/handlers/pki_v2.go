package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
	"github.com/gorilla/mux"
)

func (h *Handler) notifyPKIChange(caID string) {
	if h.kmipCertMgr != nil {
		h.kmipCertMgr.Invalidate()
	}
	if h.Cluster != nil {
		_ = h.Cluster.Broadcast(cluster.Event{Type: "pki_ca_changed", Resource: caID})
	}
}

func (h *Handler) ListPKIProfiles(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, pki.SupportedProfiles())
}

func (h *Handler) ListIntermediates(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	cas, err := h.PKI.ListIntermediates(tenantID)
	if err != nil {
		respondWithError(w, err)
		return
	}
	respondWithJSON(w, cas)
}

func (h *Handler) GenerateIntermediateCSR(w http.ResponseWriter, r *http.Request) {
	var req pki.GenerateCSRRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		return
	}
	req.CreatedBy = actorFromRequest(r)
	ca, err := h.PKI.GenerateIntermediateCSR(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, ca)
}

func (h *Handler) ActivateIntermediate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		CertificatePEM string `json:"certificate_pem"`
		ChainPEM       string `json:"chain_pem"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	ca, err := h.PKI.ActivateIntermediate(id, body.CertificatePEM, body.ChainPEM, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyPKIChange(ca.ID)
	respondWithJSON(w, ca)
}

func (h *Handler) ImportIntermediate(w http.ResponseWriter, r *http.Request) {
	var req pki.ImportIntermediateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		return
	}
	req.CreatedBy = actorFromRequest(r)
	ca, err := h.PKI.ImportIntermediate(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyPKIChange(ca.ID)
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, ca)
}

func (h *Handler) CreateDevIntermediate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name         string `json:"name"`
		CommonName   string `json:"common_name"`
		Organization string `json:"organization"`
		TenantID     string `json:"tenant_id"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &body); err != nil {
			return
		}
	}
	ca, err := h.PKI.CreateDevIntermediate(body.Name, body.CommonName, body.Organization, body.TenantID, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyPKIChange(ca.ID)
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, ca)
}

func (h *Handler) UpdateIntermediateStatus(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		Status string `json:"status"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	ca, err := h.PKI.SetIntermediateStatus(id, body.Status, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyPKIChange(ca.ID)
	respondWithJSON(w, ca)
}

func (h *Handler) DeleteIntermediate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if err := h.PKI.DeleteIntermediate(id, actorFromRequest(r)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyPKIChange(id)
	respondWithJSON(w, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) DownloadIntermediateChain(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	ca, err := h.PKI.GetIntermediate(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	chain := strings.TrimSpace(ca.CertificatePEM)
	if ca.ChainPEM != "" {
		chain += "\n" + strings.TrimSpace(ca.ChainPEM)
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write([]byte(chain + "\n"))
}

func (h *Handler) DownloadIntermediateCRL(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	crlPEM, err := h.PKI.GenerateCRL(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Write([]byte(crlPEM))
}

func (h *Handler) ListIssuedCertificates(w http.ResponseWriter, r *http.Request) {
	subID := r.URL.Query().Get("intermediate_id")
	certs, err := h.PKI.ListCertificates(subID)
	if err != nil {
		respondWithError(w, err)
		return
	}
	respondWithJSON(w, certs)
}

func (h *Handler) IssuePKICertificate(w http.ResponseWriter, r *http.Request) {
	var req pki.IssueCertificateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		return
	}
	if err := h.Policies.ValidateCertIssuance(req.TTLDays, req.Tags); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.IssuedBy = actorFromRequest(r)
	bundle, err := h.PKI.IssueCertificate(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil && bundle != nil && bundle.Certificate != nil {
		h.Webhooks.Dispatch("cert.issued", "pki/cert/"+bundle.Certificate.CommonName, req.IssuedBy, bundle.Certificate.Tags, map[string]interface{}{
			"cert_id": bundle.Certificate.ID, "profile": bundle.Certificate.Profile, "algorithm": bundle.Certificate.Algorithm, "not_after": bundle.Certificate.NotAfter,
		})
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, bundle)
}

func (h *Handler) RevokePKICertificate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &body); err != nil {
			return
		}
	}
	cert, err := h.PKI.RevokeCertificate(id, body.Reason, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if h.Webhooks != nil && cert != nil {
		h.Webhooks.Dispatch("cert.revoked", "pki/cert/"+cert.CommonName, actorFromRequest(r), cert.Tags, map[string]interface{}{
			"cert_id": cert.ID, "serial": cert.SerialNumber, "reason": body.Reason,
		})
	}
	respondWithJSON(w, cert)
}

func (h *Handler) VerifyPQCCertificate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	valid, detail, err := h.PKI.VerifyPQCHybridCertificate(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"certificate_id": id,
		"pqc_valid":      valid,
		"detail":         detail,
	})
}

// ============================================================================
// Built-in RFC 8555 ACME v2 Auto-Enrollment Endpoints (JWS + EAB + Bearer)
// ============================================================================

func acmeBaseURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			scheme = proto
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + r.Host + "/api/acme"
}

func isACMEJWSRequest(r *http.Request) bool {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(ct, "application/jose+json")
}

func (h *Handler) requireACMEBearerIssue(w http.ResponseWriter, r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || tok == r.Header.Get("Authorization") {
		http.Error(w, "ACME requires RFC 8555 JWS (application/jose+json) or Bearer authorization", http.StatusUnauthorized)
		return false
	}
	actor, ok := h.resolveActorFromToken(tok)
	if !ok {
		http.Error(w, "Invalid or expired Bearer token", http.StatusUnauthorized)
		return false
	}
	if !h.hasResourcePermission(actor, "pki", "issue", "*") {
		http.Error(w, "Access denied: pki:issue permission required", http.StatusForbidden)
		return false
	}
	return true
}

func (h *Handler) ACMEDirectory(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	respondWithJSON(w, map[string]interface{}{
		"newNonce":   base + "/new-nonce",
		"newAccount": base + "/new-account",
		"newOrder":   base + "/new-order",
		"meta": map[string]interface{}{
			"website":                 "https://github.com/cryptkeeperhq/cryptkeeper",
			"externalAccountRequired": true,
		},
	})
}

func (h *Handler) ACMENewNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) ACMENewAccount(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	if isACMEJWSRequest(r) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hdr, payload, _, err := h.ACME.VerifyJWS(raw, false, base+"/new-account")
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		acct, err := h.ACME.RegisterAccountJWS(hdr, payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
		w.Header().Set("Location", base+"/account/"+acct.ID)
		w.WriteHeader(http.StatusCreated)
		respondWithJSON(w, map[string]interface{}{
			"status": "valid",
			"orders": base + "/account/" + acct.ID + "/orders",
		})
		return
	}

	if !h.requireACMEBearerIssue(w, r) {
		return
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"status": "valid",
		"orders": base + "/orders",
	})
}

func (h *Handler) ACMENewOrder(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	var body struct {
		Domains     []string `json:"domains"`
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	accountID := ""
	jwsMode := isACMEJWSRequest(r)
	if jwsMode {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, payload, acct, err := h.ACME.VerifyJWS(raw, true, base+"/new-order")
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		accountID = acct.ID
		if err := json.Unmarshal(payload, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else {
		if !h.requireACMEBearerIssue(w, r) {
			return
		}
		if err := decodeJSONBody(w, r, &body); err != nil {
			return
		}
	}

	domains := body.Domains
	for _, id := range body.Identifiers {
		if id.Value != "" {
			domains = append(domains, id.Value)
		}
	}
	order, err := h.ACME.CreateOrderForAccount(accountID, domains)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.Header().Set("Location", base+"/order/"+order.ID)
	w.WriteHeader(http.StatusCreated)
	if jwsMode {
		rfcIDs := make([]map[string]string, 0, len(order.Identifiers))
		for _, d := range order.Identifiers {
			rfcIDs = append(rfcIDs, map[string]string{"type": "dns", "value": d})
		}
		respondWithJSON(w, map[string]interface{}{
			"status":         order.Status,
			"expires":        order.ExpiresAt.Format("2006-01-02T15:04:05Z"),
			"identifiers":    rfcIDs,
			"authorizations": []string{base + "/authz/" + order.ID},
			"finalize":       base + "/finalize/" + order.ID,
		})
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"order":    order,
		"finalize": "/acme/finalize/" + order.ID,
	})
}

func (h *Handler) ACMEGetOrder(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	orderID := mux.Vars(r)["id"]
	var jwsAcct *pki.ACMEAccount
	if isACMEJWSRequest(r) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var err error
		_, _, jwsAcct, err = h.ACME.VerifyJWS(raw, true, base+"/order/"+orderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
	} else if !h.requireACMEBearerIssue(w, r) {
		return
	}
	order, ok := h.ACME.GetOrder(orderID)
	if !ok {
		http.Error(w, "acme: order not found", http.StatusNotFound)
		return
	}
	if jwsAcct != nil && order.AccountID != "" && order.AccountID != jwsAcct.ID {
		http.Error(w, "acme: order belongs to another account", http.StatusForbidden)
		return
	}
	rfcIDs := make([]map[string]string, 0, len(order.Identifiers))
	for _, d := range order.Identifiers {
		rfcIDs = append(rfcIDs, map[string]string{"type": "dns", "value": d})
	}
	resp := map[string]interface{}{
		"status":         order.Status,
		"expires":        order.ExpiresAt.Format("2006-01-02T15:04:05Z"),
		"identifiers":    rfcIDs,
		"authorizations": []string{base + "/authz/" + order.ID},
		"finalize":       base + "/finalize/" + order.ID,
	}
	if order.Status == "valid" && order.CertificatePEM != "" {
		resp["certificate"] = base + "/cert/" + order.ID
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	respondWithJSON(w, resp)
}

func (h *Handler) ACMEGetAuthz(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	orderID := mux.Vars(r)["id"]
	var jwsAcct *pki.ACMEAccount
	if isACMEJWSRequest(r) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var err error
		_, _, jwsAcct, err = h.ACME.VerifyJWS(raw, true, base+"/authz/"+orderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
	} else if !h.requireACMEBearerIssue(w, r) {
		return
	}
	order, ok := h.ACME.GetOrder(orderID)
	if !ok {
		http.Error(w, "acme: authorization not found", http.StatusNotFound)
		return
	}
	if jwsAcct != nil && order.AccountID != "" && order.AccountID != jwsAcct.ID {
		http.Error(w, "acme: authorization belongs to another account", http.StatusForbidden)
		return
	}
	cn := ""
	if len(order.Identifiers) > 0 {
		cn = order.Identifiers[0]
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	respondWithJSON(w, map[string]interface{}{
		"identifier": map[string]string{"type": "dns", "value": cn},
		"status":     "valid",
		"expires":    order.ExpiresAt.Format("2006-01-02T15:04:05Z"),
		"challenges": []map[string]interface{}{},
	})
}

func (h *Handler) ACMEFinalizeOrder(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	orderID := mux.Vars(r)["id"]
	var body struct {
		CSR            string `json:"csr"`
		CSRPEM         string `json:"csr_pem"`
		IntermediateID string `json:"intermediate_id"`
		PQCHybrid      bool   `json:"pqc_hybrid"`
	}
	jwsMode := isACMEJWSRequest(r)
	ttlDays := 90
	if jwsMode {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, payload, acct, err := h.ACME.VerifyJWS(raw, true, base+"/finalize/"+orderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		existingOrder, exists := h.ACME.GetOrder(orderID)
		if !exists {
			http.Error(w, "acme: order not found", http.StatusNotFound)
			return
		}
		if existingOrder.AccountID != "" && existingOrder.AccountID != acct.ID {
			http.Error(w, "acme: order belongs to another account", http.StatusForbidden)
			return
		}
		if err := json.Unmarshal(payload, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		subID, pqc, eabTTL := h.ACME.EABDefaultsForAccount(acct)
		if subID != "" {
			body.IntermediateID = subID
		}
		if pqc {
			body.PQCHybrid = true
		}
		ttlDays = eabTTL
	} else {
		if !h.requireACMEBearerIssue(w, r) {
			return
		}
		if r.ContentLength > 0 {
			if err := decodeJSONBody(w, r, &body); err != nil {
				return
			}
		}
	}

	csrPEM := body.CSRPEM
	if csrPEM == "" && body.CSR != "" {
		var err error
		csrPEM, err = pki.DecodeBase64URLDERCSR(body.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	if err := h.Policies.ValidateCertIssuance(ttlDays, nil); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	order, bundle, err := h.ACME.FinalizeOrderWithTTL(orderID, csrPEM, body.IntermediateID, body.PQCHybrid, ttlDays)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	if jwsMode {
		rfcIDs := make([]map[string]string, 0, len(order.Identifiers))
		for _, d := range order.Identifiers {
			rfcIDs = append(rfcIDs, map[string]string{"type": "dns", "value": d})
		}
		respondWithJSON(w, map[string]interface{}{
			"status":         order.Status,
			"expires":        order.ExpiresAt.Format("2006-01-02T15:04:05Z"),
			"identifiers":    rfcIDs,
			"authorizations": []string{base + "/authz/" + order.ID},
			"finalize":       base + "/finalize/" + order.ID,
			"certificate":    base + "/cert/" + order.ID,
		})
		return
	}
	respondWithJSON(w, map[string]interface{}{
		"order":  order,
		"bundle": bundle,
	})
}

func (h *Handler) ACMEGetCert(w http.ResponseWriter, r *http.Request) {
	base := acmeBaseURL(r)
	orderID := mux.Vars(r)["id"]
	var jwsAcct *pki.ACMEAccount
	if isACMEJWSRequest(r) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var err error
		_, _, jwsAcct, err = h.ACME.VerifyJWS(raw, true, base+"/cert/"+orderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
	} else if !h.requireACMEBearerIssue(w, r) {
		return
	}
	order, ok := h.ACME.GetOrder(orderID)
	if !ok || order.CertificatePEM == "" {
		http.Error(w, "acme: certificate not ready", http.StatusNotFound)
		return
	}
	if jwsAcct != nil && order.AccountID != "" && order.AccountID != jwsAcct.ID {
		http.Error(w, "acme: certificate belongs to another account", http.StatusForbidden)
		return
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write([]byte(order.CertificatePEM))
}

func (h *Handler) ACMEListOrders(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, h.ACME.ListOrders())
}

func (h *Handler) ACMEListEABKeys(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, h.ACME.ListEABKeys())
}

func (h *Handler) ACMECreateEABKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string `json:"name"`
		IntermediateID string `json:"intermediate_id"`
		PQCHybrid      bool   `json:"pqc_hybrid"`
		MaxTTLDays     int    `json:"max_ttl_days"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	key, err := h.ACME.CreateEABKey(body.Name, body.IntermediateID, body.PQCHybrid, body.MaxTTLDays, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.recordWAL("ACME_EAB_CREATE", "acme/eab/"+key.KID, actorFromRequest(r), map[string]interface{}{
		"name": key.Name, "pqc_hybrid": key.PQCHybrid, "max_ttl_days": key.MaxTTLDays,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, key)
}

func (h *Handler) ACMERevokeEABKey(w http.ResponseWriter, r *http.Request) {
	kid := mux.Vars(r)["kid"]
	if err := h.ACME.RevokeEABKey(kid); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.recordWAL("ACME_EAB_REVOKE", "acme/eab/"+kid, actorFromRequest(r), nil)
	w.WriteHeader(http.StatusNoContent)
}
