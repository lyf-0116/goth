package goth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestSessionBaseFieldSets(t *testing.T) {
	t.Parallel()

	full := SessionBase[FullSessionFields]{
		AuthURL:      "auth",
		AccessToken:  "access",
		RefreshToken: "refresh",
		ExpiresAt:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	tests := []struct {
		name     string
		session  interface{ Marshal() string }
		expected string
	}{
		{
			name:     "auth and access",
			session:  SessionBase[AuthAccessSessionFields]{AuthURL: full.AuthURL, AccessToken: full.AccessToken},
			expected: `{"AuthURL":"auth","AccessToken":"access"}`,
		},
		{
			name:     "auth access and expiry",
			session:  SessionBase[AuthExpirySessionFields]{AuthURL: full.AuthURL, AccessToken: full.AccessToken, ExpiresAt: full.ExpiresAt},
			expected: `{"AuthURL":"auth","AccessToken":"access","ExpiresAt":"2026-01-02T03:04:05Z"}`,
		},
		{
			name:     "auth access and refresh",
			session:  SessionBase[AuthRefreshSessionFields]{AuthURL: full.AuthURL, AccessToken: full.AccessToken, RefreshToken: full.RefreshToken},
			expected: `{"AuthURL":"auth","AccessToken":"access","RefreshToken":"refresh"}`,
		},
		{
			name:     "full",
			session:  full,
			expected: `{"AuthURL":"auth","AccessToken":"access","RefreshToken":"refresh","ExpiresAt":"2026-01-02T03:04:05Z"}`,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := test.session.Marshal(); got != test.expected {
				t.Fatalf("Marshal() = %s, want %s", got, test.expected)
			}
		})
	}
}

func TestSessionBaseSetTokenUsesFieldSet(t *testing.T) {
	t.Parallel()

	token := &oauth2.Token{
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}

	authOnly := &SessionBase[AuthAccessSessionFields]{}
	authOnly.SetToken(token)
	if authOnly.AccessToken != token.AccessToken || authOnly.RefreshToken != "" || !authOnly.ExpiresAt.IsZero() {
		t.Fatalf("auth-only session received unsupported token fields: %+v", authOnly)
	}

	full := &SessionBase[FullSessionFields]{}
	full.SetToken(token)
	if full.AccessToken != token.AccessToken || full.RefreshToken != token.RefreshToken || !full.ExpiresAt.Equal(token.Expiry) {
		t.Fatalf("full session did not receive token fields: %+v", full)
	}
}

func TestSessionBaseUnmarshalLegacySession(t *testing.T) {
	t.Parallel()

	session := &SessionBase[FullSessionFields]{}
	err := UnmarshalSession(`{"AuthURL":"auth","AccessToken":"access"}`, session)
	if err != nil {
		t.Fatal(err)
	}
	if session.AuthURL != "auth" || session.AccessToken != "access" {
		t.Fatalf("legacy fields were not restored: %+v", session)
	}
	if session.RefreshToken != "" || !session.ExpiresAt.IsZero() {
		t.Fatalf("missing legacy fields should remain zero: %+v", session)
	}
}

func TestSessionBaseAuthorize(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if got := r.Form.Get("code"); got != "code" {
			t.Errorf("code = %q, want code", got)
		}
		if got := r.Form.Get("client_id"); got != "client" {
			t.Errorf("client_id = %q, want client", got)
		}
		if got := r.Form.Get("client_secret"); got != "secret" {
			t.Errorf("client_secret = %q, want secret", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "access",
			"refresh_token": "refresh",
			"expires_in":    3600,
			"token_type":    "Bearer",
		})
	}))
	defer server.Close()

	provider := &sessionTestProvider{config: &oauth2.Config{
		ClientID:     "client",
		ClientSecret: "secret",
		Endpoint: oauth2.Endpoint{
			TokenURL:  server.URL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}}

	session := &SessionBase[FullSessionFields]{}
	token, err := session.Authorize(provider, url.Values{"code": {"code"}})
	if err != nil {
		t.Fatal(err)
	}
	if token != "access" || session.AccessToken != "access" || session.RefreshToken != "refresh" || session.ExpiresAt.IsZero() {
		t.Fatalf("unexpected authorized session: token=%q session=%+v", token, session)
	}
}

type sessionTestProvider struct {
	config *oauth2.Config
	name   string
}

func (p *sessionTestProvider) Name() string { return p.name }

func (p *sessionTestProvider) SetName(name string) { p.name = name }

func (p *sessionTestProvider) BeginAuth(string) (Session, error) { return nil, nil }

func (p *sessionTestProvider) UnmarshalSession(string) (Session, error) { return nil, nil }

func (p *sessionTestProvider) FetchUser(Session) (User, error) { return User{}, nil }

func (p *sessionTestProvider) Debug(bool) {}

func (p *sessionTestProvider) RefreshToken(string) (*oauth2.Token, error) { return nil, nil }

func (p *sessionTestProvider) RefreshTokenAvailable() bool { return false }

func (p *sessionTestProvider) OAuth2Config() *oauth2.Config { return p.config }

func (p *sessionTestProvider) Client() *http.Client { return http.DefaultClient }

var _ Provider = &sessionTestProvider{}
var _ OAuth2SessionProvider = &sessionTestProvider{}
var _ sessionHTTPClientProvider = &sessionTestProvider{}
