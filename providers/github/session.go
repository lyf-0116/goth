package github

import (
	"github.com/markbates/goth"
)

// Session stores data during the auth process with GitHub.
type Session = goth.SessionBase[goth.AuthAccessSessionFields]

var _ goth.Session = &Session{}

// UnmarshalSession will unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	sess := &Session{}
	err := goth.UnmarshalSession(data, sess)
	return sess, err
}
