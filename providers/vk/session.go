package vk

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// Session stores data during the auth process with VK.
type Session struct {
	goth.SessionBase[goth.AuthExpirySessionFields]
	email string
}

var _ goth.Session = &Session{}

// OAuth2Config returns the OAuth2 configuration used by the provider session.
func (p *Provider) OAuth2Config() *oauth2.Config {
	return p.config
}

// Authorize the session with VK and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)
	token, err := p.config.Exchange(goth.ContextForClient(p.Client()), params.Get("code"))
	if err != nil {
		return "", err
	}

	if !token.Valid() {
		return "", goth.ErrInvalidToken
	}

	email, ok := token.Extra("email").(string)
	if !ok {
		return "", errors.New("Cannot fetch user email")
	}

	s.SetToken(token)
	s.email = email
	return s.AccessToken, nil
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL     string    `json:"AuthURL"`
		AccessToken string    `json:"AccessToken"`
		ExpiresAt   time.Time `json:"ExpiresAt"`
	}{s.AuthURL, s.AccessToken, s.ExpiresAt}
	b, _ := json.Marshal(value)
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
