package gofortify

import (
	"time"
)

type BlacklistDriver string

const (
	BlacklistDriverRedis  BlacklistDriver = "redis"
	BlacklistDriverMemory BlacklistDriver = "memory"
)

// Blacklist is the store used for revoked token identifiers and the incident time.
//
// Get must return (nil, nil) when the key does not exist, and a non-nil error only
// when the store itself could not be read (connection error, timeout, ...).
// This distinction matters: a missing key may start a new incident, a failed read must not.
type Blacklist interface {
	Get(key string) (any, error)
	Set(key string, value any, expired time.Duration) error
	Delete(key string) error
}

var blacklistInstance Blacklist

// SetBlacklist registers the blacklist implementation to use.
// Call this once at startup after LoadJWTConfig().
func SetBlacklist(bl Blacklist) {
	blacklistInstance = bl
}

func GetBlacklist() Blacklist {
	return blacklistInstance
}

// getBlacklist returns the registered blacklist, or ErrBlacklistNotConfigured instead of a nil interface.
func getBlacklist() (Blacklist, error) {
	if blacklistInstance == nil {
		return nil, ErrBlacklistNotConfigured
	}
	return blacklistInstance, nil
}

func AddBlacklistToken(jti string, duration time.Duration) error {
	bl, err := getBlacklist()
	if err != nil {
		return err
	}
	return bl.Set(jti, true, duration)
}
