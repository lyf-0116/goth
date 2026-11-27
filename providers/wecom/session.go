package wecom

import (
	"encoding/json"

	"github.com/markbates/goth"
)

// Session stores data during the auth process with WeCom.
type Session struct {
	goth.SessionBase[goth.AuthAccessSessionFields]
	UserID string
}

var _ goth.Session = &Session{}

// Authorize the session with WeCom and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)
	token, err := p.fetchToken()
	if err != nil {
		return "", err
	}
	s.AccessToken = token.AccessToken

	userID, err := p.fetchUserID(s, params.Get("code"))
	if err != nil {
		return "", err
	}
	s.UserID = userID

	return s.AccessToken, nil
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL     string `json:"AuthURL"`
		AccessToken string `json:"AccessToken"`
		UserID      string `json:"UserID"`
	}{s.AuthURL, s.AccessToken, s.UserID}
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
