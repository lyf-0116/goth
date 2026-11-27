package shopify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

const (
	shopifyHostnameRegex = `^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$`
)

// Session stores data during the auth process with Shopify.
type Session struct {
	goth.SessionBase[goth.AuthExpirySessionFields]
	Hostname string
	HMAC     string
}

var _ goth.Session = &Session{}

// OAuth2Config returns the OAuth2 configuration used by the provider session.
func (p *Provider) OAuth2Config() *oauth2.Config {
	return p.config
}

// Authorize the session with Shopify and return the access token to be stored for future use.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	// Validate the incoming HMAC is valid.
	// See: https://help.shopify.com/en/api/getting-started/authentication/oauth#verification
	digest := fmt.Sprintf(
		"code=%s&host=%s&shop=%s&state=%s&timestamp=%s",
		params.Get("code"),
		params.Get("host"),
		params.Get("shop"),
		params.Get("state"),
		params.Get("timestamp"),
	)
	h := hmac.New(sha256.New, []byte(os.Getenv("SHOPIFY_SECRET")))
	h.Write([]byte(digest))
	sha := hex.EncodeToString(h.Sum(nil))

	// Ensure our HMAC hash's match.
	if sha != params.Get("hmac") {
		return "", errors.New("Invalid HMAC received")
	}

	// Validate the hostname matches what we're expecting.
	// See: https://help.shopify.com/en/api/getting-started/authentication/oauth#step-3-confirm-installation
	re := regexp.MustCompile(shopifyHostnameRegex)
	if !re.MatchString(params.Get("shop")) {
		return "", errors.New("Invalid hostname received")
	}

	// Make the exchange for an access token.
	p := provider.(*Provider)
	token, err := p.config.Exchange(goth.ContextForClient(p.Client()), params.Get("code"))
	if err != nil {
		return "", err
	}

	// Ensure it's valid.
	if !token.Valid() {
		return "", goth.ErrInvalidToken
	}

	s.SetToken(token)
	s.Hostname = params.Get("hostname")
	s.HMAC = params.Get("hmac")

	return token.AccessToken, nil
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL     string    `json:"AuthURL"`
		AccessToken string    `json:"AccessToken"`
		Hostname    string    `json:"Hostname"`
		HMAC        string    `json:"HMAC"`
		ExpiresAt   time.Time `json:"ExpiresAt"`
	}{s.AuthURL, s.AccessToken, s.Hostname, s.HMAC, s.ExpiresAt}
	b, _ := json.Marshal(value)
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
