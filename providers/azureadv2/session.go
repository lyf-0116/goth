package azureadv2

import (
	"encoding/json"
	"time"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// Session is the implementation of `goth.Session`
type Session struct {
	goth.SessionBase[goth.FullSessionFields]
}

var _ goth.Session = &Session{}

// OAuth2Config returns the OAuth2 configuration used by the provider session.
func (p *Provider) OAuth2Config() *oauth2.Config {
	return p.config
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL      string    `json:"au"`
		AccessToken  string    `json:"at"`
		RefreshToken string    `json:"rt"`
		ExpiresAt    time.Time `json:"exp"`
	}{s.AuthURL, s.AccessToken, s.RefreshToken, s.ExpiresAt}
	b, _ := json.Marshal(value)
	return string(b)
}

func (s Session) String() string {
	return s.Marshal()
}

// UnmarshalSession wil unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	value := struct {
		AuthURL      string    `json:"au"`
		AccessToken  string    `json:"at"`
		RefreshToken string    `json:"rt"`
		ExpiresAt    time.Time `json:"exp"`
	}{}
	if err := json.Unmarshal([]byte(data), &value); err != nil {
		return nil, err
	}
	session := &Session{}
	session.AuthURL = value.AuthURL
	session.AccessToken = value.AccessToken
	session.RefreshToken = value.RefreshToken
	session.ExpiresAt = value.ExpiresAt
	return session, nil
}
