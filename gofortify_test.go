package gofortify

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testUser struct{ id string }

func (u testUser) GetSubjectKey() string { return u.id }

// flakyBlacklist wraps a memory blacklist and can simulate store failures.
type flakyBlacklist struct {
	*MemoryBlacklist
	failGet bool
	failSet bool
}

var errStoreDown = errors.New("connection refused")

func (f *flakyBlacklist) Get(key string) (any, error) {
	if f.failGet {
		return nil, errStoreDown
	}
	return f.MemoryBlacklist.Get(key)
}

func (f *flakyBlacklist) Set(key string, value any, expired time.Duration) error {
	if f.failSet {
		return errStoreDown
	}
	return f.MemoryBlacklist.Set(key, value, expired)
}

func setup(t testing.TB) *flakyBlacklist {
	t.Helper()
	Config = &JWTConfig{
		IssuerServer:    "http://test",
		SigningMethod:   "HS256",
		JWTSecretKey:    "test-secret-key-at-least-32-bytes!!",
		AccessTokenTTL:  30,
		RefreshTokenTTL: 60,
		IncidentKey:     "jwt_incident",
	}
	bl := &flakyBlacklist{MemoryBlacklist: NewMemoryBlacklist()}
	SetBlacklist(bl)
	nowFunc = time.Now
	t.Cleanup(func() {
		SetBlacklist(nil)
		nowFunc = time.Now
	})
	return bl
}

func issuePair(t testing.TB) (access, atv, refresh string) {
	t.Helper()
	user := testUser{id: "42"}
	access, atv, err := Encode(user, AccessToken, true, "ua", "access-jti", "refresh-jti")
	if err != nil {
		t.Fatalf("encode access: %v", err)
	}
	refresh, _, err = Encode(user, RefreshToken, false, "ua", "refresh-jti", "access-jti")
	if err != nil {
		t.Fatalf("encode refresh: %v", err)
	}
	return access, atv, refresh
}

func TestValidateAccessTokenWithATV(t *testing.T) {
	setup(t)
	access, atv, _ := issuePair(t)

	tok := access
	payload, err := ValidateAccessToken(&tok, &atv)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if payload.SUB != "42" {
		t.Errorf("SUB = %q, want 42", payload.SUB)
	}
	if strings.HasPrefix(payload.ATV, "$2") {
		t.Errorf("ATV claim still looks like a bcrypt hash: %q", payload.ATV)
	}

	tok = "Bearer " + access
	wrong := "not-the-verifier"
	if _, err := ValidateAccessToken(&tok, &wrong); !errors.Is(err, ErrInvalidAccessTokenVerifier) {
		t.Errorf("wrong ATV: err = %v, want ErrInvalidAccessTokenVerifier", err)
	}

	tok = access
	if _, err := ValidateAccessToken(&tok, nil); !errors.Is(err, ErrMissingRequiredAccessTokenVerifierCookie) {
		t.Errorf("missing ATV: err = %v, want ErrMissingRequiredAccessTokenVerifierCookie", err)
	}
}

func TestValidateRefreshTokenAndType(t *testing.T) {
	setup(t)
	access, atv, refresh := issuePair(t)

	tok := refresh
	if _, err := ValidateRefreshToken(&tok); err != nil {
		t.Fatalf("valid refresh token rejected: %v", err)
	}

	tok = access
	if _, err := ValidateRefreshToken(&tok); !errors.Is(err, ErrInvalidTokenType) {
		t.Errorf("access as refresh: err = %v, want ErrInvalidTokenType", err)
	}
	tok = refresh
	if _, err := ValidateAccessToken(&tok, &atv); !errors.Is(err, ErrInvalidTokenType) {
		t.Errorf("refresh as access: err = %v, want ErrInvalidTokenType", err)
	}
}

func TestRevoke(t *testing.T) {
	setup(t)
	access, atv, _ := issuePair(t)

	tok := access
	if _, err := Revoke(&tok); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	tok = access
	if _, err := ValidateAccessToken(&tok, &atv); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("revoked token: err = %v, want ErrExpiredToken", err)
	}
}

func TestTransientReadErrorDoesNotResetIncidentTime(t *testing.T) {
	bl := setup(t)
	access, atv, _ := issuePair(t)

	before, _ := bl.MemoryBlacklist.Get(Config.IncidentKey)

	// a store outage must fail closed without touching the incident time
	bl.failGet = true
	nowFunc = func() time.Time { return time.Now().Add(time.Hour) }
	tok := access
	if _, err := ValidateAccessToken(&tok, &atv); !errors.Is(err, ErrBlacklistUnavailable) {
		t.Fatalf("during outage: err = %v, want ErrBlacklistUnavailable", err)
	}
	after, _ := bl.MemoryBlacklist.Get(Config.IncidentKey)
	if before != after {
		t.Fatalf("incident time overwritten during outage: %v -> %v", before, after)
	}

	// once the store is back, the same token is still valid
	bl.failGet = false
	tok = access
	if _, err := ValidateAccessToken(&tok, &atv); err != nil {
		t.Errorf("after recovery: valid token rejected: %v", err)
	}
}

func TestWipedBlacklistStartsNewIncident(t *testing.T) {
	bl := setup(t)
	access, atv, _ := issuePair(t)

	// store lost (e.g. memory driver restart, redis flush) a little later
	if err := bl.MemoryBlacklist.Delete(Config.IncidentKey); err != nil {
		t.Fatal(err)
	}
	nowFunc = func() time.Time { return time.Now().Add(5 * time.Second) }

	tok := access
	if _, err := ValidateAccessToken(&tok, &atv); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("token issued before incident: err = %v, want ErrExpiredToken", err)
	}
	for _, key := range []string{"access-jti", "refresh-jti"} {
		if v, _ := bl.MemoryBlacklist.Get(key); v == nil {
			t.Errorf("%s not blacklisted after incident", key)
		}
	}
}

func TestCorruptedIncidentTimeIsReset(t *testing.T) {
	bl := setup(t)
	_ = bl.MemoryBlacklist.Set(Config.IncidentKey, "true", 0)

	got, err := GetIncidentTime()
	if err != nil {
		t.Fatalf("GetIncidentTime: %v", err)
	}
	if stored, _ := bl.MemoryBlacklist.Get(Config.IncidentKey); stored != got {
		t.Errorf("stored incident = %v, want %v", stored, got)
	}
}

func TestIncidentTimeFromRedisString(t *testing.T) {
	bl := setup(t)
	_ = bl.MemoryBlacklist.Set(Config.IncidentKey, "1700000000", 0)

	got, err := GetIncidentTime()
	if err != nil || got != 1700000000 {
		t.Errorf("GetIncidentTime = %d, %v; want 1700000000, nil", got, err)
	}
}

func TestEncodeRejectsEmptyIdentifiers(t *testing.T) {
	setup(t)
	user := testUser{id: "42"}
	if _, _, err := Encode(user, AccessToken, true, "ua", "", "pti"); !errors.Is(err, ErrEmptyTokenIdentifier) {
		t.Errorf("empty jti: err = %v, want ErrEmptyTokenIdentifier", err)
	}
	if _, _, err := Encode(user, AccessToken, true, "ua", "jti", ""); !errors.Is(err, ErrEmptyTokenIdentifier) {
		t.Errorf("empty pti: err = %v, want ErrEmptyTokenIdentifier", err)
	}
}

func TestEncodeFailsWhenStoreUnavailable(t *testing.T) {
	bl := setup(t)
	bl.failGet = true
	if _, _, err := Encode(testUser{id: "42"}, AccessToken, true, "ua", "j", "p"); !errors.Is(err, ErrBlacklistUnavailable) {
		t.Errorf("err = %v, want ErrBlacklistUnavailable", err)
	}
}

func TestBlacklistNotConfigured(t *testing.T) {
	setup(t)
	SetBlacklist(nil)
	if _, err := GetIncidentTime(); !errors.Is(err, ErrBlacklistNotConfigured) {
		t.Errorf("err = %v, want ErrBlacklistNotConfigured", err)
	}
}

func TestConfigFromEnvDefaultIncidentKey(t *testing.T) {
	t.Setenv("JWT_BLACKLIST_INCIDENT_TIME_KEY", "")
	if got := configFromEnv().IncidentKey; got != "jwt_incident" {
		t.Errorf("IncidentKey = %q, want jwt_incident", got)
	}
	t.Setenv("JWT_BLACKLIST_INCIDENT_TIME_KEY", "custom")
	if got := configFromEnv().IncidentKey; got != "custom" {
		t.Errorf("IncidentKey = %q, want custom", got)
	}
}

func TestConnectRedisInvalidDB(t *testing.T) {
	setup(t)
	Config.RedisDatabase = "abc"
	if err := ConnectRedis(); err == nil {
		t.Error("expected error for invalid JWT_REDIS_DB")
	}
}

func BenchmarkValidateAccessToken(b *testing.B) {
	setup(b)
	access, atv, _ := issuePair(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tok := access
		if _, err := ValidateAccessToken(&tok, &atv); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDecodeRejectsOtherAlgorithm(t *testing.T) {
	setup(t)
	if _, _, err := Encode(testUser{id: "42"}, RefreshToken, false, "ua", "j", "p"); err != nil {
		t.Fatal(err)
	}
	// same secret, same family, different algorithm
	claims := (&Payload{ISS: Config.IssuerServer, IAT: time.Now().Unix(), EXP: time.Now().Add(time.Hour).Unix(),
		JTI: "j", PTI: "p", SUB: "42", TYPE: RefreshToken}).ToMapClaims()
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString([]byte(Config.JWTSecretKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(forged); !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
		t.Errorf("HS512 token accepted with HS256 config: err = %v", err)
	}
}

func TestDecodeRejectsOtherIssuer(t *testing.T) {
	setup(t)
	_, _, refresh := issuePair(t)
	Config.IssuerServer = "http://other-service"
	if _, err := Decode(refresh); !errors.Is(err, jwt.ErrTokenInvalidIssuer) {
		t.Errorf("foreign issuer: err = %v, want ErrTokenInvalidIssuer", err)
	}
}

func TestRevokeAccessTokenRevokesRefreshToken(t *testing.T) {
	bl := setup(t)
	access, _, refresh := issuePair(t)

	tok := access
	if _, err := Revoke(&tok); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	tok = refresh
	if _, err := ValidateRefreshToken(&tok); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("refresh after access revoke: err = %v, want ErrExpiredToken", err)
	}

	// the refresh token must stay blocked for its whole lifetime, not the access token's 30 min
	entry := bl.MemoryBlacklist.store["refresh-jti"]
	minUntil := time.Now().Add(time.Duration(Config.RefreshTokenTTL)*time.Minute - time.Minute)
	if entry.expiresAt.Before(minUntil) {
		t.Errorf("pair token blacklisted until %v, want at least %v", entry.expiresAt, minUntil)
	}
}

func TestRevokeRefreshTokenRevokesAccessToken(t *testing.T) {
	setup(t)
	access, atv, refresh := issuePair(t)

	tok := refresh
	if _, err := Revoke(&tok); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	tok = access
	if _, err := ValidateAccessToken(&tok, &atv); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("access after refresh revoke: err = %v, want ErrExpiredToken", err)
	}
}

// Decode used to read Config only inside the keyfunc; pinning the algorithm
// reads it up front, so an unloaded config must be an error, not a panic.
func TestUnloadedConfigReturnsError(t *testing.T) {
	saved := Config
	Config = nil
	t.Cleanup(func() { Config = saved })

	if _, err := Decode(""); !errors.Is(err, ErrConfigNotLoaded) {
		t.Errorf("Decode: err = %v, want ErrConfigNotLoaded", err)
	}
	tok := "Bearer x"
	if _, err := ValidateAccessToken(&tok, nil); !errors.Is(err, ErrConfigNotLoaded) {
		t.Errorf("ValidateAccessToken: err = %v, want ErrConfigNotLoaded", err)
	}
	if _, _, err := Encode(testUser{id: "1"}, AccessToken, true, "ua", "j", "p"); !errors.Is(err, ErrConfigNotLoaded) {
		t.Errorf("Encode: err = %v, want ErrConfigNotLoaded", err)
	}
}
