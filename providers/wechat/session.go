package wechat

import (
	"encoding/json"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// Session stores data during the auth process with Wechat.
type Session struct {
	goth.SessionBase[goth.FullSessionFields]
	Openid  string
	Unionid string
}

var _ goth.Session = &Session{}

// OAuth2Config returns the OAuth2 configuration used by the provider session.
func (p *Provider) OAuth2Config() *oauth2.Config {
	return p.config
}

// Authorize the session with Wechat and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)
	token, openid, err := p.fetchToken(params.Get("code"))
	if err != nil {
		return "", err
	}

	if !token.Valid() {
		return "", goth.ErrInvalidToken
	}

	s.SetToken(token)
	s.Openid = openid
	return token.AccessToken, nil
}

func (s Session) Marshal() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s Session) String() string {
	return s.Marshal()
}

// UnmarshalSession wil unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
