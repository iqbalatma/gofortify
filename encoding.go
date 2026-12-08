package gofortify

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func getDefaultPayload() *Payload {
	return &Payload{
		ATV:  "",
		ISS:  Config.IssuerServer,
		IAT:  time.Now().Unix(),
		EXP:  time.Now().Unix(),
		NBF:  time.Now().Unix(),
		JTI:  "",
		PTI:  "",
		SUB:  "",
		IUA:  "",
		IUC:  true,
		TYPE: AccessToken,
	}
}

func Encode(
	subject Subject,
	tokenType TokenType,
	iuc bool,
	iua string,
	jti string,
	pti string,
) (string, string, error) {
	if Config == nil {
		return "", "", ErrConfigNotLoaded
	}

	if jti == "" || pti == "" {
		return "", "", ErrEmptyTokenIdentifier
	}

	key, err := GetSigningKey()
	if err != nil {
		return "", "", err
	}

	// make sure the incident time exists before issuing, so this token is not
	// rejected later by an incident started after it was signed
	if _, err := GetIncidentTime(); err != nil {
		return "", "", err
	}

	payload := getDefaultPayload()
	payload.TYPE = tokenType
	payload.SUB = subject.GetSubjectKey()
	payload.IUA = iua
	payload.IUC = iuc
	payload.JTI = jti
	payload.PTI = pti

	atv, err := addATV(payload)
	if err != nil {
		return "", "", err
	}

	addTTL(payload)

	token := jwt.NewWithClaims(GetSigningMethod(),
		payload.ToMapClaims(),
	)

	signedString, err := token.SignedString(key)
	if err != nil {
		return "", "", err
	}
	return signedString, atv, err
}

func addTTL(payload *Payload) {
	if payload.TYPE == AccessToken {
		payload.EXP = time.Now().Add(time.Duration(Config.AccessTokenTTL) * time.Minute).Unix()
	} else {
		payload.EXP = time.Now().Add(time.Duration(Config.RefreshTokenTTL) * time.Minute).Unix()
	}
}

func addATV(payload *Payload) (string, error) {
	if payload.TYPE == AccessToken {
		var atv = uuid.New().String()
		payload.ATV = hashATV(atv)

		return atv, nil
	}

	return "", nil
}

// hashATV hashes the access token verifier with SHA-256.
// The verifier is a random UUID (122 bits of entropy), so a slow password hash
// such as bcrypt adds no security and costs ~50-100ms of CPU per request.
func hashATV(atv string) string {
	sum := sha256.Sum256([]byte(atv))
	return hex.EncodeToString(sum[:])
}

func verifyATV(hashed string, atv string) bool {
	return subtle.ConstantTimeCompare([]byte(hashATV(atv)), []byte(hashed)) == 1
}
