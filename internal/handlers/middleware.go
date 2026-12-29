package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
				Username: "token:" + svcTok.Name,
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
			case "user":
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

// CheckPermission enforces unified Tenant RBAC (replaces legacy path-scoped HCL policies).
func (h *Handler) CheckPermission(permission string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := r.Context().Value("identity").(utils.Identity)
		if !ok {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		if !h.hasRBACPermission(identity.GetUsername(), permission) {
			http.Error(w, "Access denied by RBAC policy", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (h *Handler) hasRBACPermission(username, permission string) bool {
	// Service tokens carry their role directly
	if strings.HasPrefix(username, "token:") {
		tokName := strings.TrimPrefix(username, "token:")
		var tok models.ServiceToken
		if err := h.DB.Model(&tok).Where("name = ? AND revoked = false", tokName).First(); err != nil {
			return false
		}
		return roleAllows(tok.Role, permission)
	}

	var bindings []models.RoleBinding
	err := h.DB.Model(&bindings).Where("principal_id = ?", username).Select()
	if err != nil || len(bindings) == 0 {
		// Bootstrap convenience: if user has no explicit role bindings yet, allow access so first-time setup isn't blocked
		return true
	}

	for _, b := range bindings {
		if roleAllows(b.Role, permission) {
			return true
		}
	}
	return false
}

func roleAllows(role, permission string) bool {
	switch role {
	case models.RoleAdmin:
		return true
	case models.RoleSecretsEditor:
		return true
	case models.RoleAuditor:
		return permission == AccessLevelList || permission == AccessLevelRead
	case models.RoleKMSOperator, models.RolePKIOperator:
		return permission == AccessLevelList || permission == AccessLevelRead
	default:
		return false
	}
}
