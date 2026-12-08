package gofortify

func Revoke(jwtToken *string) (*Payload, error) {
	RemoveBearer(jwtToken)
	payload, err := Decode(*jwtToken)
	if err != nil {
		return nil, err
	}

	// revoke the pair too: logging out with an access token must also kill its refresh token
	if err := BlacklistTokenAndPairToken(payload); err != nil {
		return nil, err
	}

	return payload, nil
}
