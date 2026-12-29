package handlers

import (
	"net/http"
	"strings"

	"github.com/cryptkeeperhq/cryptkeeper/internal/pki"
	"github.com/gorilla/mux"
)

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
	_ = decodeJSONBody(w, r, &body)
	ca, err := h.PKI.CreateDevIntermediate(body.Name, body.CommonName, body.Organization, body.TenantID, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, ca)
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
	req.IssuedBy = actorFromRequest(r)
	bundle, err := h.PKI.IssueCertificate(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, bundle)
}

func (h *Handler) RevokePKICertificate(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSONBody(w, r, &body)
	cert, err := h.PKI.RevokeCertificate(id, body.Reason, actorFromRequest(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	respondWithJSON(w, cert)
}
