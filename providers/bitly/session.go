package bitly

import "github.com/markbates/goth"

// Session stores data during the auth process with Bitly.
type Session = goth.SessionBase[goth.AuthAccessSessionFields]

// Ensure `bitly.Session` implements `goth.Session`.
var _ goth.Session = &Session{}

// UnmarshalSession will unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
