package handlers

import (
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
// Built-in RFC 8555 ACME v2 Auto-Enrollment Endpoints
// ============================================================================

func (h *Handler) ACMEDirectory(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	base := scheme + "://" + r.Host + "/api/acme"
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
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"status": "valid",
		"orders": "/acme/orders",
	})
}

func (h *Handler) ACMENewOrder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domains     []string `json:"domains"`
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	domains := body.Domains
	for _, id := range body.Identifiers {
		if id.Value != "" {
			domains = append(domains, id.Value)
		}
	}
	order, err := h.ACME.CreateOrder(domains)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"order":    order,
		"finalize": "/acme/finalize/" + order.ID,
	})
}

func (h *Handler) ACMEFinalizeOrder(w http.ResponseWriter, r *http.Request) {
	orderID := mux.Vars(r)["id"]
	var body struct {
		CSRPEM         string `json:"csr_pem"`
		IntermediateID string `json:"intermediate_id"`
		PQCHybrid      bool   `json:"pqc_hybrid"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &body); err != nil {
			return
		}
	}
	if err := h.Policies.ValidateCertIssuance(90, nil); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	order, bundle, err := h.ACME.FinalizeOrder(orderID, body.CSRPEM, body.IntermediateID, body.PQCHybrid)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Replay-Nonce", h.ACME.NewNonce())
	respondWithJSON(w, map[string]interface{}{
		"order":  order,
		"bundle": bundle,
	})
}

func (h *Handler) ACMEListOrders(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, h.ACME.ListOrders())
}
