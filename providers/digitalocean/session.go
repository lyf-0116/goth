package digitalocean

import "github.com/markbates/goth"

// Session stores data during the auth process with DigitalOcean.
type Session = goth.SessionBase[goth.FullSessionFields]

var _ goth.Session = &Session{}

// UnmarshalSession wil unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
