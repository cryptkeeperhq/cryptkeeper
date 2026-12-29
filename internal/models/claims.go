package models

import "github.com/golang-jwt/jwt/v5"

type Claims struct {
	AuthType string `json:"auth_type"`
	Username string `json:"username"`
	UserID   string `json:"user_id"`
	jwt.RegisteredClaims
}
