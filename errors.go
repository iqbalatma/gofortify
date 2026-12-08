package gofortify

import "errors"

var ErrInvalidTokenType = errors.New("you are using invalid token type to access this resource")
var ErrMissingRequiredAccessTokenVerifierCookie = errors.New("missing required access token verifier cookie")
var ErrExpiredToken = errors.New("your token is expired")
var ErrInvalidAccessTokenVerifier = errors.New("invalid access token verifier cookie")
var ErrJWTSubjectNotFound = errors.New("subject not found")
var ErrBlacklistNotConfigured = errors.New("gofortify: blacklist is not configured, set JWT_BLACKLIST_DRIVER or call SetBlacklist")
var ErrBlacklistUnavailable = errors.New("gofortify: blacklist store is unavailable")
var ErrConfigNotLoaded = errors.New("gofortify: configuration is not loaded, call LoadJWTConfig first")
var ErrEmptyTokenIdentifier = errors.New("gofortify: jti and pti must not be empty")
