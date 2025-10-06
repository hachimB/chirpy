package auth

import (
	"testing"
	"github.com/google/uuid"
	"time"
	"net/http"
)


func TestMakeJWTAndValidateJWT(t *testing.T) {
	userID := uuid.New()
	secret := "mysecret"

	// Make a token that expires in 2 minutes
	token, err := MakeJWT(userID, secret, 2*time.Minute)
	if err != nil {
		t.Fatalf("unexpected error creating JWT: %v", err)
	}

	// Now validate the token
	parsedID, err := ValidateJWT(token, secret)
	if err != nil {
		t.Fatalf("unexpected error validating JWT: %v", err)
	}

	// The parsed userID should match the one we put in
	if parsedID != userID {
		t.Errorf("expected userID %v, got %v", userID, parsedID)
	}
}


func TestGetBearerToken(t *testing.T) {
	headers1 := http.Header{}
	headers2 := http.Header{}
	headers1.Set("Authorization", "Bearer OKKK")
	headers2.Set("Authorization", "Bearer ")
	
	token_string, err := GetBearerToken(headers1)
	if err != nil {
		t.Fatalf("Unexpeted error")
	}

	_, err = GetBearerToken(headers2)
	if err != nil {
		t.Fatalf("Missing string token !")
	}

	if token_string != "OKKK" {
		t.Errorf("Expected %s", token_string)
	}
}