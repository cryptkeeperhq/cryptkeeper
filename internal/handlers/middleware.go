package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/metrics"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/cryptkeeperhq/cryptkeeper/internal/utils"
	"github.com/golang-jwt/jwt/v5"
)

const requestIDKey = "REQUEST_ID"

func (h *Handler) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		tokenStr := r.Header.Get("Authorization")
		if !strings.HasPrefix(tokenStr, "Bearer ") {
			http.Error(w, "Authorization header is required", http.StatusUnauthorized)
			return
		}
		tokenStr = strings.TrimPrefix(tokenStr, "Bearer ")

		var identity utils.Identity

		if strings.HasPrefix(tokenStr, "ck_tok_") {
			// Machine / Service Token authentication
			var svcTok models.ServiceToken
			err := h.DB.Model(&svcTok).
				Where("token_hash = ? AND revoked = false", hashServiceToken(tokenStr)).
				First()
			if err != nil {
				http.Error(w, "Invalid or revoked service token", http.StatusUnauthorized)
				return
			}
			if svcTok.ExpiresAt != nil && time.Now().UTC().After(*svcTok.ExpiresAt) {
				http.Error(w, "Service token expired", http.StatusUnauthorized)
				return
			}
			now := time.Now().UTC()
			_, _ = h.DB.Model(&svcTok).Set("last_used_at = ?", now).WherePK().Update()

			identity = utils.UserIdentity{
				UserID:   svcTok.ID,
				Username: "token:" + svcTok.ID,
			}
		} else {
			// Standard JWT v5 authentication
			claims := &models.Claims{}
			token, err := jwt.ParseWithClaims(tokenStr, claims, func(token *jwt.Token) (interface{}, error) {
				if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
				}
				return h.JWTKey, nil
			})
			if err != nil {
				if errors.Is(err, jwt.ErrSignatureInvalid) {
					http.Error(w, "Invalid token signature", http.StatusUnauthorized)
					return
				}
				http.Error(w, "Error parsing token", http.StatusUnauthorized)
				return
			}
			if !token.Valid {
				http.Error(w, "Invalid token", http.StatusUnauthorized)
				return
			}

			switch claims.AuthType {
			case "user", "workload":
				identity = utils.UserIdentity{
					UserID:   claims.UserID,
					Username: claims.Username,
				}
			case "approle":
				identity = utils.AppRoleIdentity{
					AppRoleID: claims.UserID,
					RoleName:  claims.UserID,
				}
			default:
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}

		ctx := context.WithValue(r.Context(), "identity", identity)

		defer func() {
			requestID, ok := r.Context().Value(requestIDKey).(string)
			if !ok {
				requestID = "unknown"
			}
			metrics.RequestCount.WithLabelValues(r.URL.Path).Inc()
			metrics.RequestDuration.WithLabelValues(r.URL.Path).Observe(time.Since(start).Seconds())
			h.Config.Logger.Info(
				"Request",
				"request_id", requestID,
				"method", r.Method,
				"uri", r.RequestURI,
				"path", r.URL.Path,
				"duration", time.Since(start),
			)
		}()

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// resolveActorFromToken validates a Bearer JWT or ck_tok_ Service Token and returns the RBAC actor string.
func (h *Handler) resolveActorFromToken(tokenStr string) (string, bool) {
	tokenStr = strings.TrimSpace(tokenStr)
	if tokenStr == "" {
		return "", false
	}
	if strings.HasPrefix(tokenStr, "ck_tok_") {
		if h.DB == nil {
			return "", false
		}
		var svcTok models.ServiceToken
		if err := h.DB.Model(&svcTok).
			Where("token_hash = ? AND revoked = false", hashServiceToken(tokenStr)).
			First(); err != nil {
			return "", false
		}
		if svcTok.ExpiresAt != nil && time.Now().UTC().After(*svcTok.ExpiresAt) {
			return "", false
		}
		return "token:" + svcTok.ID, true
	}
	claims := &models.Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return h.JWTKey, nil
	})
	if err != nil || !token.Valid || claims.Username == "" {
		return "", false
	}
	return claims.Username, true
}

// CheckPermission enforces unified Resource-Scoped RBAC on Secrets & Namespaces.
func (h *Handler) CheckPermission(permission string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := r.Context().Value("identity").(utils.Identity)
		if !ok {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		targetPath := r.URL.Query().Get("path")
		if !h.hasResourcePermission(identity.GetUsername(), "secret", permission, targetPath) {
			http.Error(w, fmt.Sprintf("Access denied by RBAC policy (%s on %s)", permission, targetPath), http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RequirePermission enforces RBAC on control-plane and subsystem routes.
func (h *Handler) RequirePermission(resourceType, action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := r.Context().Value("identity").(utils.Identity)
		if !ok {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
		if !h.hasResourcePermission(identity.GetUsername(), resourceType, action, "*") {
			http.Error(w, fmt.Sprintf("Access denied by RBAC policy (%s:%s)", resourceType, action), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) hasRBACPermission(username, permission string) bool {
	return h.hasResourcePermission(username, "secret", permission, "*")
}

func (h *Handler) hasResourcePermission(username, resourceType, action, target string) bool {
	return h.hasResourcePermissionAny(username, resourceType, action, target)
}

func (h *Handler) hasResourcePermissionAny(username, resourceType, action string, targets ...string) bool {
	// Service tokens carry their role & resource scope directly (looked up by unique token ID)
	if strings.HasPrefix(username, "token:") {
		tokID := strings.TrimPrefix(username, "token:")
		var tok models.ServiceToken
		if err := h.DB.Model(&tok).Where("id = ? AND revoked = false", tokID).First(); err != nil {
			return false
		}
		b := models.RoleBinding{
			Role:             tok.Role,
			ResourceType:     tok.ResourceType,
			ResourcePatterns: tok.ResourcePatterns,
			Actions:          tok.Actions,
		}
		for _, tgt := range targets {
			if BindingAllows(b, resourceType, action, tgt) {
				return true
			}
		}
		return false
	}

	// Workload Identity principals evaluate directly against workload_trust_rules
	// (no role_bindings race condition; deleting or disabling a rule revokes access immediately).
	if strings.HasPrefix(username, "workload:") {
		parts := strings.SplitN(username, ":", 3)
		if len(parts) < 2 || h.DB == nil {
			return false
		}
		var rule WorkloadTrustRule
		if err := h.DB.Model(&rule).Where("id = ? AND enabled = true", parts[1]).First(); err != nil {
			return false
		}
		b := models.RoleBinding{
			Role:             rule.Role,
			ResourceType:     rule.ResourceType,
			ResourcePatterns: rule.ResourcePatterns,
			Actions:          rule.Actions,
		}
		for _, tgt := range targets {
			if BindingAllows(b, resourceType, action, tgt) {
				return true
			}
		}
		return false
	}

	var bindings []models.RoleBinding
	err := h.DB.Model(&bindings).Where("principal_id = ?", username).Select()
	if err != nil {
		// Fail closed on database errors
		return false
	}
	if len(bindings) == 0 {
		// Only allow bootstrap fallback when ZERO role bindings exist in the entire cluster.
		// Once RBAC is configured (any binding exists), users without bindings are denied by default.
		totalBindings, countErr := h.DB.Model((*models.RoleBinding)(nil)).Count()
		if countErr != nil || totalBindings > 0 {
			return false
		}
		return true
	}

	for _, b := range bindings {
		for _, tgt := range targets {
			if BindingAllows(b, resourceType, action, tgt) {
				return true
			}
		}
	}
	return false
}

func defaultResourceTypeForRole(role string) string {
	switch role {
	case models.RoleSecretsEditor:
		return "secret"
	case models.RoleKMSOperator:
		return "kms"
	case models.RolePKIOperator:
		return "pki"
	default:
		return "*"
	}
}

func normalizeStringSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// BindingAllows evaluates whether a single RoleBinding permits (resourceType, action, target).
func BindingAllows(b models.RoleBinding, resourceType, action, target string) bool {
	if b.Role == models.RoleAdmin && (b.ResourceType == "" || b.ResourceType == "*") && (len(b.ResourcePatterns) == 0 || (len(b.ResourcePatterns) == 1 && b.ResourcePatterns[0] == "*")) && len(b.Actions) == 0 {
		return true
	}

	// 1. Check resource type
	effectiveType := b.ResourceType
	if effectiveType == "" {
		effectiveType = defaultResourceTypeForRole(b.Role)
	}
	if effectiveType != "*" && effectiveType != resourceType {
		// kms-operator also covers transform when resourceType == "transform" and effectiveType == "kms"
		if !(effectiveType == "kms" && resourceType == "transform") {
			return false
		}
	}

	// 2. Check action (explicit Actions override role defaults for least-privilege scoping)
	if len(b.Actions) > 0 {
		allowed := false
		for _, a := range b.Actions {
			if a == "*" || strings.EqualFold(a, action) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	} else if !roleAllowsResourceAction(b.Role, resourceType, action) {
		return false
	}

	// 3. Check resource pattern(s)
	if len(b.ResourcePatterns) == 0 {
		return true
	}
	if target == "*" {
		for _, pat := range b.ResourcePatterns {
			if pat == "*" || pat == "/*" {
				return true
			}
		}
		return false
	}
	if target == "" {
		// Empty target only allowed if binding is wildcard-scoped
		for _, pat := range b.ResourcePatterns {
			if pat == "*" || pat == "/*" {
				return true
			}
		}
		return false
	}
	for _, pat := range b.ResourcePatterns {
		if MatchesResourcePattern(pat, target) {
			return true
		}
	}
	return false
}

func roleAllowsResourceAction(role, resourceType, action string) bool {
	switch role {
	case models.RoleAdmin:
		return true
	case models.RoleSecretsEditor:
		return resourceType == "secret"
	case models.RoleKMSOperator:
		return resourceType == "kms" || resourceType == "transform"
	case models.RolePKIOperator:
		return resourceType == "pki"
	case models.RoleAuditor:
		return action == AccessLevelList || action == AccessLevelRead
	default:
		return false
	}
}

// MatchesResourcePattern supports exact match, "*" wildcard, path prefix "/projects/foo/*",
// and glob patterns like "prod-pqc-*" or "/projects/*/secrets".
func MatchesResourcePattern(pattern, target string) bool {
	pattern = strings.TrimSpace(pattern)
	target = strings.TrimSpace(target)
	if pattern == "*" || pattern == "" {
		return true
	}
	if pattern == target {
		return true
	}
	// Handle prefix wildcard like "/projects/foo/*" matching both "/projects/foo" and "/projects/foo/bar/baz"
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if target == prefix || strings.HasPrefix(target, prefix+"/") {
			return true
		}
	}
	// Handle general prefix wildcard like "prod-pqc-*"
	if strings.HasSuffix(pattern, "*") && !strings.Contains(pattern[:len(pattern)-1], "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(target, prefix) {
			return true
		}
	}
	if matched, err := path.Match(pattern, target); err == nil && matched {
		return true
	}
	return false
}
