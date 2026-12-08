package gofortify

func Revoke(jwtToken *string) (*Payload, error) {
	RemoveBearer(jwtToken)
	payload, err := Decode(*jwtToken)
	if err != nil {
		return nil, err
	}

	if err := BlacklistToken(payload); err != nil {
		return nil, err
	}

	return payload, nil
}
