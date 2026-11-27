package goth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Params is used to pass data to sessions for authorization. An existing
// implementation, and the one most likely to be used, is `url.Values`.
type Params interface {
	Get(string) string
}

// Session needs to be implemented as part of the provider package.
// It will be marshaled and persisted between requests to "tie"
// the start and the end of the authorization process with a
// 3rd party provider.
type Session interface {
	// GetAuthURL returns the URL for the authentication end-point for the provider.
	GetAuthURL() (string, error)
	// Marshal generates a string representation of the Session for storing between requests.
	Marshal() string
	// Authorize should validate the data from the provider and return an access token
	// that can be stored for later access to the provider.
	Authorize(Provider, Params) (string, error)
}

// SessionFieldSet identifies the token fields persisted by a SessionBase.
// Providers use a field-set marker as the type argument for SessionBase so
// unsupported fields are omitted from the serialized session instead of being
// stored as misleading zero values.
type SessionFieldSet uint8

const (
	SessionFieldAuthURL SessionFieldSet = 1 << iota
	SessionFieldAccessToken
	SessionFieldRefreshToken
	SessionFieldExpiresAt
)

// ErrInvalidToken is returned when a provider returns an OAuth token that is
// missing required token fields.
var ErrInvalidToken = errors.New("Invalid token received from provider")

const (
	SessionFieldsAuthAccess  = SessionFieldAuthURL | SessionFieldAccessToken
	SessionFieldsAuthExpiry  = SessionFieldAuthURL | SessionFieldAccessToken | SessionFieldExpiresAt
	SessionFieldsAuthRefresh = SessionFieldAuthURL | SessionFieldAccessToken | SessionFieldRefreshToken
	SessionFieldsFull        = SessionFieldAuthURL | SessionFieldAccessToken | SessionFieldRefreshToken | SessionFieldExpiresAt
)

// SessionFields is the constraint implemented by the field-set markers below.
type SessionFields interface {
	fields() SessionFieldSet
}

// AuthAccessSessionFields persists only the authorization URL and access token.
type AuthAccessSessionFields struct{}

func (AuthAccessSessionFields) fields() SessionFieldSet { return SessionFieldsAuthAccess }

// AuthExpirySessionFields persists the authorization URL, access token, and
// expiry.
type AuthExpirySessionFields struct{}

func (AuthExpirySessionFields) fields() SessionFieldSet { return SessionFieldsAuthExpiry }

// AuthRefreshSessionFields persists the authorization URL, access token, and
// refresh token.
type AuthRefreshSessionFields struct{}

func (AuthRefreshSessionFields) fields() SessionFieldSet { return SessionFieldsAuthRefresh }

// FullSessionFields persists the authorization URL, access token, refresh
// token, and expiry.
type FullSessionFields struct{}

func (FullSessionFields) fields() SessionFieldSet { return SessionFieldsFull }

// OAuth2SessionProvider is implemented by providers whose authorization code
// can be exchanged using their oauth2.Config. Providers with a non-standard
// exchange flow can keep their own Authorize implementation and use
// SessionBase.SetToken to populate the common fields.
type OAuth2SessionProvider interface {
	OAuth2Config() *oauth2.Config
}

// sessionHTTPClientProvider lets SessionBase use the same HTTP client as the
// provider during the token exchange.
type sessionHTTPClientProvider interface {
	Client() *http.Client
}

// SessionBase contains the fields shared by OAuth-style provider sessions.
// The field-set type parameter controls which of the optional token fields are
// populated and serialized.
type SessionBase[F SessionFields] struct {
	AuthURL      string    `json:"AuthURL"`
	AccessToken  string    `json:"AccessToken"`
	RefreshToken string    `json:"RefreshToken"`
	ExpiresAt    time.Time `json:"ExpiresAt"`
}

// GetAuthURL returns the URL set by the provider's BeginAuth method.
func (s SessionBase[F]) GetAuthURL() (string, error) {
	if s.AuthURL == "" {
		return "", errors.New(NoAuthUrlErrorMessage)
	}
	return s.AuthURL, nil
}

// Authorize exchanges the authorization code using the provider's oauth2
// configuration and stores the fields supported by this session.
func (s *SessionBase[F]) Authorize(provider Provider, params Params) (string, error) {
	tokenProvider, ok := provider.(OAuth2SessionProvider)
	if !ok {
		return "", errors.New("provider does not expose an oauth2 configuration")
	}

	ctx := oauth2.NoContext
	if clientProvider, ok := provider.(sessionHTTPClientProvider); ok {
		ctx = ContextForClient(clientProvider.Client())
	}

	token, err := tokenProvider.OAuth2Config().Exchange(ctx, params.Get("code"))
	if err != nil {
		return "", err
	}
	if !token.Valid() {
		return "", ErrInvalidToken
	}

	s.SetToken(token)
	return token.AccessToken, nil
}

// SetToken copies token values into the fields supported by the session.
// Custom Authorize implementations can use it after completing their own
// token exchange.
func (s *SessionBase[F]) SetToken(token *oauth2.Token) {
	fields := s.FieldSet()
	s.AccessToken = token.AccessToken
	if fields&SessionFieldRefreshToken != 0 {
		s.RefreshToken = token.RefreshToken
	}
	if fields&SessionFieldExpiresAt != 0 {
		s.ExpiresAt = token.Expiry
	}
}

// FieldSet returns the fields supported by this session type.
func (s SessionBase[F]) FieldSet() SessionFieldSet {
	var fields F
	return fields.fields()
}

// Marshal serializes the common session fields supported by this session type.
func (s SessionBase[F]) Marshal() string {
	var value any
	switch s.FieldSet() {
	case SessionFieldsAuthAccess:
		value = struct {
			AuthURL     string `json:"AuthURL"`
			AccessToken string `json:"AccessToken"`
		}{s.AuthURL, s.AccessToken}
	case SessionFieldsAuthExpiry:
		value = struct {
			AuthURL     string    `json:"AuthURL"`
			AccessToken string    `json:"AccessToken"`
			ExpiresAt   time.Time `json:"ExpiresAt"`
		}{s.AuthURL, s.AccessToken, s.ExpiresAt}
	case SessionFieldsAuthRefresh:
		value = struct {
			AuthURL      string `json:"AuthURL"`
			AccessToken  string `json:"AccessToken"`
			RefreshToken string `json:"RefreshToken"`
		}{s.AuthURL, s.AccessToken, s.RefreshToken}
	default:
		value = struct {
			AuthURL      string    `json:"AuthURL"`
			AccessToken  string    `json:"AccessToken"`
			RefreshToken string    `json:"RefreshToken"`
			ExpiresAt    time.Time `json:"ExpiresAt"`
		}{s.AuthURL, s.AccessToken, s.RefreshToken, s.ExpiresAt}
	}

	b, _ := json.Marshal(value)
	return string(b)
}

func (s SessionBase[F]) String() string {
	return s.Marshal()
}

// UnmarshalSession decodes a serialized session. Missing fields retain their
// zero value, which keeps sessions written before a field was introduced
// readable.
func UnmarshalSession(data string, session any) error {
	return json.NewDecoder(strings.NewReader(data)).Decode(session)
}
