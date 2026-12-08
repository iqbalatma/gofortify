package gofortify

import (
	"fmt"
	"time"
)

func ValidateRefreshToken(jwtToken *string) (*Payload, error) {
	RemoveBearer(jwtToken)
	payload, err := Decode(*jwtToken)
	if err != nil {
		return nil, err
	}

	if err := validateStoredState(payload, RefreshToken); err != nil {
		return nil, err
	}

	return payload, nil
}

// validateStoredState runs the checks shared by access and refresh tokens:
// incident time, token type, expiry and blacklist.
// When the blacklist cannot be read it fails closed with ErrBlacklistUnavailable.
func validateStoredState(payload *Payload, expectedType TokenType) error {
	incidentTime, err := GetIncidentTime()
	if err != nil {
		return err
	}

	//it's mean this token is created before incident time, could be it's actually on blacklist but the list is gone
	//so blacklist all token that created before incident time
	if payload.IAT < incidentTime {
		// best effort: the token is rejected whether or not this write succeeds
		_ = BlacklistTokenAndPairToken(payload)
		return ErrExpiredToken
	}

	if payload.TYPE != expectedType {
		return ErrInvalidTokenType
	}

	//if now greater than exp, mean it's already expired, no need to check blacklist
	if time.Now().Unix() > payload.EXP {
		return ErrExpiredToken
	}

	bl, err := getBlacklist()
	if err != nil {
		return err
	}
	revoked, err := bl.Get(payload.JTI)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBlacklistUnavailable, err)
	}
	if revoked != nil {
		return ErrExpiredToken
	}

	return nil
}
