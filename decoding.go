package gofortify

import (
	"github.com/golang-jwt/jwt/v5"
)

func Decode(jwtString string) (*Payload, error) {
	if Config == nil {
		return nil, ErrConfigNotLoaded
	}

	payload := &Payload{}
	// pin the algorithm to the configured one and require our own issuer, so a token
	// signed with another algorithm of the same key family, or by another issuer
	// sharing the key, is rejected
	token, err := jwt.Parse(jwtString, func(t *jwt.Token) (interface{}, error) {
		return GetVerificationKey()
	},
		jwt.WithValidMethods([]string{Config.SigningMethod}),
		jwt.WithIssuer(Config.IssuerServer),
		jwt.WithExpirationRequired(),
	)

	if err != nil {
		return nil, err
	}

	//from parse to jwt claims
	claims, _ := token.Claims.(jwt.MapClaims)
	err = payload.FromMapClaims(claims)

	if err != nil {
		return nil, err
	}
	return payload, nil
}
