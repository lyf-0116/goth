package deezer

import (
	"errors"
	"time"

	"github.com/markbates/goth"
)

// Session stores data during the auth process with Deezer.
type Session struct {
	goth.SessionBase[goth.AuthExpirySessionFields]
}

var _ goth.Session = &Session{}

// Authorize the session with Deezer and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)

	ctx := goth.ContextForClient(p.Client())
	token, err := p.config.Exchange(ctx, params.Get("code"))
	if err != nil {
		return "", err
	}

	if !token.Valid() {
		return "", goth.ErrInvalidToken
	}

	expires, ok := token.Extra("expires").(float64)
	if !ok {
		return "", errors.New("Invalid token received from provider")
	}

	s.SetToken(token)
	s.ExpiresAt = time.Now().Add(time.Second * time.Duration(expires))
	return token.AccessToken, nil
}

// UnmarshalSession wil unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
