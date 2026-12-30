package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func (h *Handler) RegisterUser(w http.ResponseWriter, r *http.Request) {
	var user models.User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	user.Username = strings.TrimSpace(user.Username)
	if user.Username == "" || user.Password == "" {
		http.Error(w, "username and password are required", http.StatusBadRequest)
		return
	}

	existingUsers, _ := h.DB.Model((*models.User)(nil)).Count()
	// In production mode, disable public self-registration once an initial user exists.
	if h.Config.IsProduction() && existingUsers > 0 {
		http.Error(w, "Self-registration is disabled in production; contact an administrator", http.StatusForbidden)
		return
	}
	// Never allow public self-registration to claim a reserved admin account once users exist.
	if existingUsers > 0 && strings.EqualFold(user.Username, "admin") {
		http.Error(w, "Reserved username cannot be self-registered", http.StatusForbidden)
		return
	}
	// Enforce unique usernames.
	if dup, err := h.DB.Model((*models.User)(nil)).Where("LOWER(username) = LOWER(?)", user.Username).Count(); err == nil && dup > 0 {
		http.Error(w, "username already exists", http.StatusConflict)
		return
	}

	user.ID = uuid.New().String()
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "Failed to hash password", http.StatusInternalServerError)
		return
	}
	user.Password = string(hashedPassword)
	user.CreatedAt = time.Now().UTC()

	_, err = h.DB.Model(&user).Insert()
	if err != nil {
		if strings.Contains(err.Error(), "23505") {
			http.Error(w, "username already exists", http.StatusConflict)
			return
		}
		http.Error(w, "Failed to create user", http.StatusInternalServerError)
		return
	}

	// Bootstrap: if this is the very first user, grant them the admin role binding.
	if existingUsers == 0 {
		_, _ = h.DB.Model(&models.RoleBinding{
			ID:               uuid.New().String(),
			PrincipalType:    "user",
			PrincipalID:      user.Username,
			Role:             models.RoleAdmin,
			ResourceType:     "*",
			ResourcePatterns: []string{"*"},
			CreatedBy:        "system",
			CreatedAt:        time.Now().UTC(),
		}).Insert()
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":       user.ID,
		"username": user.Username,
		"name":     user.Name,
	})
}

func (h *Handler) AuthenticateUser(w http.ResponseWriter, r *http.Request) {
	var creds models.User
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var user models.User
	err := h.DB.Model(&user).Where("username = ?", creds.Username).First()
	if err != nil {
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(creds.Password))
	if err != nil {
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	expirationTime := time.Now().Add(h.Policies.SessionDuration())
	claims := &models.Claims{
		Username: user.Username,
		UserID:   user.ID,
		AuthType: "user",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(h.JWTKey)
	if err != nil {
		log.Printf("Error signing token: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"token":    tokenString,
		"username": user.Username,
		"name":     user.Name,
		"id":       user.ID,
		"roles":    []string{},
	})
}
