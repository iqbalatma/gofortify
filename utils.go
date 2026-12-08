package gofortify

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// nowFunc is the clock used for the incident time; replaced in tests.
var nowFunc = time.Now

func RemoveBearer(token *string) {
	*token = strings.TrimSpace(*token)
	splitToken := strings.SplitN(*token, " ", 2)
	if len(splitToken) == 2 && splitToken[0] == "Bearer" {
		*token = splitToken[1]
	}
}

// GetIncidentTime returns the incident timestamp; tokens issued before it are rejected.
//
// When the key is missing (blacklist wiped or restarted) or holds a malformed value,
// a new incident is started at the current time. When the blacklist cannot be read,
// it returns ErrBlacklistUnavailable and never overwrites the stored incident time:
// a transient read error must not log out every user.
func GetIncidentTime() (int64, error) {
	bl, err := getBlacklist()
	if err != nil {
		return 0, err
	}

	value, err := bl.Get(Config.IncidentKey)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrBlacklistUnavailable, err)
	}

	if value != nil {
		if incidentTime, ok := parseIncidentTime(value); ok {
			return incidentTime, nil
		}
	}

	now := nowFunc().Unix()
	if err := bl.Set(Config.IncidentKey, now, 0); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrBlacklistUnavailable, err)
	}
	return now, nil
}

// parseIncidentTime accepts int64 (memory driver) and decimal strings (redis driver).
func parseIncidentTime(value any) (int64, bool) {
	switch v := value.(type) {
	case int64:
		return v, true
	case string:
		parsed, err := strconv.ParseInt(v, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func BlacklistToken(payload *Payload) error {
	return AddBlacklistToken(payload.JTI, time.Until(time.Unix(payload.EXP, 0)))
}

// BlacklistTokenAndPairToken blacklists the token and its pair token (PTI).
// The pair's expiry is not known here, so the PTI is kept for the longest token
// lifetime: revoking a short-lived access token must also block its refresh token
// for the refresh token's whole lifetime, not just the access token's.
func BlacklistTokenAndPairToken(payload *Payload) error {
	if err := BlacklistToken(payload); err != nil {
		return err
	}
	if payload.PTI == "" {
		return nil
	}
	return AddBlacklistToken(payload.PTI, maxTokenTTL())
}

func maxTokenTTL() time.Duration {
	return time.Duration(max(Config.AccessTokenTTL, Config.RefreshTokenTTL)) * time.Minute
}
