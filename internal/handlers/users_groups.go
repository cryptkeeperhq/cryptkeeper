package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"golang.org/x/crypto/bcrypt"
)

func (h *Handler) CreateUser(w http.ResponseWriter, r *http.Request) {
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

	// Enforce unique usernames so duplicate rows cannot break authentication or shadow accounts.
	if count, err := h.DB.Model((*models.User)(nil)).Where("LOWER(username) = LOWER(?)", user.Username).Count(); err == nil && count > 0 {
		http.Error(w, "username already exists", http.StatusConflict)
		return
	}

	user.ID = uuid.New().String()
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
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
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.recordWAL("USER_CREATE", "users/"+user.Username, actorFromRequest(r), map[string]interface{}{"id": user.ID})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"id":       user.ID,
		"username": user.Username,
		"name":     user.Name,
	})
}

func (h *Handler) CreateGroup(w http.ResponseWriter, r *http.Request) {
	var group models.Group
	if err := json.NewDecoder(r.Body).Decode(&group); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	group.ID = uuid.New().String()
	group.CreatedAt = time.Now().UTC()
	_, err := h.DB.Model(&group).Insert()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.recordWAL("GROUP_CREATE", "groups/"+group.Name, actorFromRequest(r), map[string]interface{}{"id": group.ID})
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) AddUserToGroup(w http.ResponseWriter, r *http.Request) {
	var userGroup models.UserGroup
	if err := json.NewDecoder(r.Body).Decode(&userGroup); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	_, err := h.DB.Model(&userGroup).Insert()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.recordWAL("GROUP_ADD_USER", "groups/"+userGroup.GroupID, actorFromRequest(r), map[string]interface{}{"user_id": userGroup.UserID})
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) RemoveUserFromGroup(w http.ResponseWriter, r *http.Request) {
	var userGroup models.UserGroup
	if err := json.NewDecoder(r.Body).Decode(&userGroup); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	_, err := h.DB.Model(&userGroup).Where("user_id = ? AND group_id = ?", userGroup.UserID, userGroup.GroupID).Delete()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	h.recordWAL("GROUP_REMOVE_USER", "groups/"+userGroup.GroupID, actorFromRequest(r), map[string]interface{}{"user_id": userGroup.UserID})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	var users []models.User
	err := h.DB.Model(&users).Column("id", "username", "name", "created_at").Select()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	respondWithJSON(w, users)
}

func (h *Handler) ListGroups(w http.ResponseWriter, r *http.Request) {
	var groups []models.Group
	err := h.DB.Model(&groups).Select()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	respondWithJSON(w, groups)
}

func (h *Handler) ListGroupUsers(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	groupID := vars["groupID"]

	var users []models.User
	err := h.DB.Model(&users).Distinct().
		Column("u.id", "u.username", "u.created_at").
		TableExpr("users AS u").
		Join("JOIN user_groups AS ug ON ug.user_id = u.id").
		Where("ug.group_id = ?", groupID).
		Select()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	respondWithJSON(w, users)
}

func (h *Handler) ListUserGroups(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	userID := vars["userID"]

	var groups []models.Group
	err := h.DB.Model(&groups).Distinct().
		Column("g.id", "g.name", "g.created_at").
		TableExpr("groups AS g").
		Join("JOIN user_groups AS ug ON ug.group_id = g.id").
		Where("ug.user_id = ?", userID).
		Select()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	respondWithJSON(w, groups)
}
