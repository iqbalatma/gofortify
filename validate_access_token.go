package gofortify

func ValidateAccessToken(jwtToken *string, accessTokenVerifier *string) (*Payload, error) {
	RemoveBearer(jwtToken)
	payload, err := Decode(*jwtToken)
	if err != nil {
		return nil, err
	}

	if err := validateStoredState(payload, AccessToken); err != nil {
		return nil, err
	}

	//check is atv is valid
	if payload.IUC {
		if accessTokenVerifier == nil {
			return nil, ErrMissingRequiredAccessTokenVerifierCookie
		}

		if !verifyATV(payload.ATV, *accessTokenVerifier) {
			return nil, ErrInvalidAccessTokenVerifier
		}
	}

	return payload, nil
}
