package auth


import (
	"golang.org/x/crypto/bcrypt"
	"time"
	"github.com/google/uuid"
	"github.com/golang-jwt/jwt/v5"
	"net/http"
	"strings"
	"fmt"
	"crypto/rand"
	"encoding/hex"
)


func HashPassword(password string) (string, error) {
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hashedPassword), nil
}


func CheckPasswordHash(password, hash string) error {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err != nil {
		return err
	}
	return nil
}


func MakeJWT(userID uuid.UUID, tokenSecret string, expiresIn time.Duration) (string, error) {

	claims := jwt.RegisteredClaims{
		Issuer: "chirpy",
		IssuedAt: jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiresIn)),
		Subject: userID.String(),	
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	key := []byte(tokenSecret)
	signedStrg, err := token.SignedString(key)

	if err != nil {
		return "", err
	}
	return signedStrg, nil
}


func ValidateJWT(tokenString, tokenSecret string) (uuid.UUID, error) {
	token, err := jwt.ParseWithClaims(tokenString, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error){
		return []byte(tokenSecret), nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	
	claims, ok := token.Claims.(*jwt.RegisteredClaims)
	if !ok || !token.Valid {
		return uuid.Nil, err
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return uuid.Nil, err
	}

	return userID, nil
}


func GetBearerToken(headers http.Header) (string, error) {
	authorization := headers.Get("Authorization")
	
	if authorization == "" {
		return "", fmt.Errorf("Authorisation header missing")
	}

	parts := strings.SplitN(authorization, " ", 2)
	if len(parts) != 2 || parts[1] == " " || parts[0] != "Bearer" {
		return "", fmt.Errorf("Token string missing")
	}
	return parts[1], nil
}


func MakeRefreshToken() (string, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	if err != nil {
		return "", err
	}
	encodedString := hex.EncodeToString(key)
	return encodedString, nil
}


func GetAPIKey(headers http.Header) (string, error) {
	authorization := headers.Get("Authorization")
	
	if authorization == "" {
		return "", fmt.Errorf("Authorisation header missing")
	}

	parts := strings.SplitN(authorization, " ", 2)
	if len(parts) != 2 || parts[1] == " " || parts[0] != "ApiKey" {
		return "", fmt.Errorf("Token string missing")
	}
	return parts[1], nil
}