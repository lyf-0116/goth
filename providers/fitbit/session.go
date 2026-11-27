package fitbit

import (
	"encoding/json"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// Session stores data during the auth process with Fitbit.
type Session struct {
	goth.SessionBase[goth.FullSessionFields]
	UserID string
}

var _ goth.Session = &Session{}

// OAuth2Config returns the OAuth2 configuration used by the provider session.
func (p *Provider) OAuth2Config() *oauth2.Config {
	return p.config
}

// Authorize completes the authorization with Fitbit and returns the access
// token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)
	token, err := p.config.Exchange(oauth2.NoContext, params.Get("code"), oauth2.SetAuthURLParam("code_verifier", params.Get("code_verifier")))
	if err != nil {
		return "", err
	}
	s.SetToken(token)
	s.UserID = token.Extra("user_id").(string)
	return token.AccessToken, err
}

func (s Session) Marshal() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s Session) String() string {
	return s.Marshal()
}

// UnmarshalSession will unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
