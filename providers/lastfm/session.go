package lastfm

import (
	"encoding/json"

	"github.com/markbates/goth"
)

// Session stores data during the auth process with Lastfm.
type Session struct {
	goth.SessionBase[goth.AuthAccessSessionFields]
	Login string
}

var _ goth.Session = &Session{}

// Authorize the session with LastFM and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)
	sess, err := p.GetSession(params.Get("token"))
	if err != nil {
		return "", err
	}

	s.AccessToken = sess["token"]
	s.Login = sess["login"]
	return sess["token"], err
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL     string `json:"AuthURL"`
		AccessToken string `json:"AccessToken"`
		Login       string `json:"Login"`
	}{s.AuthURL, s.AccessToken, s.Login}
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
