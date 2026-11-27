package gothic_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	. "github.com/markbates/goth/gothic"
	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

type pkceTestProvider struct {
	name        string
	stateless   bool
	lastParams  goth.Params
	lastSession *pkceTestSession
}

type pkceTestSession struct {
	AuthURL      string
	AccessToken  string
	CodeVerifier string
}

func (p *pkceTestProvider) Name() string {
	return p.name
}

func (p *pkceTestProvider) SetName(name string) {
	p.name = name
}

func (p *pkceTestProvider) BeginAuth(state string) (goth.Session, error) {
	query := url.Values{"client_id": {"test-client"}}
	if !p.stateless {
		query.Set("state", state)
	}
	return &pkceTestSession{AuthURL: "http://example.com/auth?" + query.Encode()}, nil
}

func (p *pkceTestProvider) UnmarshalSession(data string) (goth.Session, error) {
	session := &pkceTestSession{}
	if err := json.Unmarshal([]byte(data), session); err != nil {
		return nil, err
	}
	return session, nil
}

func (p *pkceTestProvider) FetchUser(session goth.Session) (goth.User, error) {
	s := session.(*pkceTestSession)
	if s.AccessToken == "" {
		return goth.User{}, fmt.Errorf("%s cannot fetch a user without an access token", p.name)
	}
	return goth.User{Provider: p.name, Name: "PKCE User", AccessToken: s.AccessToken}, nil
}

func (p *pkceTestProvider) Debug(bool) {}

func (p *pkceTestProvider) RefreshToken(string) (*oauth2.Token, error) {
	return nil, nil
}

func (p *pkceTestProvider) RefreshTokenAvailable() bool {
	return false
}

func (s *pkceTestSession) GetAuthURL() (string, error) {
	return s.AuthURL, nil
}

func (s *pkceTestSession) Marshal() string {
	data, _ := json.Marshal(s)
	return string(data)
}

func (s *pkceTestSession) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*pkceTestProvider)
	p.lastParams = params
	p.lastSession = s
	s.AccessToken = "access-token"
	return s.AccessToken, nil
}

func (s *pkceTestSession) SetCodeVerifier(codeVerifier string) {
	s.CodeVerifier = codeVerifier
}

func Test_PKCEAuthorizationAndCallback(t *testing.T) {
	a := assert.New(t)
	Store = NewProviderStore()

	provider := &pkceTestProvider{name: "pkce-authorization"}
	goth.UseProviders(provider)

	verifier := strings.Repeat("v", 43)
	originalGenerator := GenerateCodeVerifier
	GenerateCodeVerifier = func() string { return verifier }
	t.Cleanup(func() { GenerateCodeVerifier = originalGenerator })

	res := httptest.NewRecorder()
	beginReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-authorization&state=state_PKCE", nil)
	a.NoError(err)

	authURL, err := GetAuthURL(res, beginReq)
	a.NoError(err)

	parsedAuthURL, err := url.Parse(authURL)
	a.NoError(err)
	a.Equal(oauth2.S256ChallengeFromVerifier(verifier), parsedAuthURL.Query().Get("code_challenge"))
	a.Equal("S256", parsedAuthURL.Query().Get("code_challenge_method"))

	session, err := Store.Get(beginReq, SessionName)
	a.NoError(err)
	codeVerifiers, ok := session.Values[PKCEVerifierSessionKey].(map[string]string)
	a.True(ok)
	a.Equal(verifier, codeVerifiers["state_PKCE"])

	namespacedSession, ok := session.Values["pkce-authorization:state_PKCE"].(string)
	a.True(ok)
	storedSession, err := provider.UnmarshalSession(ungzipString(namespacedSession))
	a.NoError(err)
	a.Equal(verifier, storedSession.(*pkceTestSession).CodeVerifier)

	callbackReq, err := http.NewRequest(http.MethodGet,
		"/auth/callback?provider=pkce-authorization&state=state_PKCE&code=auth-code&code_verifier=from-callback", nil)
	a.NoError(err)
	a.NoError(session.Save(callbackReq, res))

	user, err := CompleteUserAuth(res, callbackReq)
	a.NoError(err)
	a.Equal("PKCE User", user.Name)
	a.Equal(verifier, provider.lastParams.Get("code_verifier"))
	a.Equal(verifier, provider.lastSession.CodeVerifier)

	_, exists := codeVerifiers["state_PKCE"]
	a.False(exists)
}

func Test_PKCECallbackRejectsMissingAndInvalidVerifier(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{
			name:   "missing",
			mutate: func(verifiers map[string]string) { delete(verifiers, "state_PKCE") },
		},
		{
			name:   "too short",
			mutate: func(verifiers map[string]string) { verifiers["state_PKCE"] = "too-short" },
		},
		{
			name:   "too long",
			mutate: func(verifiers map[string]string) { verifiers["state_PKCE"] = strings.Repeat("v", 129) },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			a := assert.New(t)
			Store = NewProviderStore()

			provider := &pkceTestProvider{name: "pkce-" + strings.ReplaceAll(testCase.name, " ", "-")}
			goth.UseProviders(provider)

			originalGenerator := GenerateCodeVerifier
			GenerateCodeVerifier = func() string { return strings.Repeat("v", 43) }
			t.Cleanup(func() { GenerateCodeVerifier = originalGenerator })

			res := httptest.NewRecorder()
			beginReq, err := http.NewRequest(http.MethodGet, "/auth?provider="+provider.Name()+"&state=state_PKCE", nil)
			a.NoError(err)
			_, err = GetAuthURL(res, beginReq)
			a.NoError(err)

			session, err := Store.Get(beginReq, SessionName)
			a.NoError(err)
			codeVerifiers := session.Values[PKCEVerifierSessionKey].(map[string]string)
			testCase.mutate(codeVerifiers)

			callbackReq, err := http.NewRequest(http.MethodGet,
				"/auth/callback?provider="+provider.Name()+"&state=state_PKCE&code=auth-code", nil)
			a.NoError(err)
			a.NoError(session.Save(callbackReq, res))

			_, err = CompleteUserAuth(res, callbackReq)
			a.Error(err)
			a.Contains(err.Error(), "code_verifier")
			a.Nil(provider.lastParams)
		})
	}
}

func Test_PKCEConcurrentAuthorizationFlows(t *testing.T) {
	a := assert.New(t)
	Store = NewProviderStore()

	provider := &pkceTestProvider{name: "pkce-concurrent"}
	goth.UseProviders(provider)

	originalGenerator := GenerateCodeVerifier
	GenerateCodeVerifier = func() string { return strings.Repeat("v", 43) }
	t.Cleanup(func() { GenerateCodeVerifier = originalGenerator })

	sharedSession, err := Store.Get(httptest.NewRequest(http.MethodGet, "/", nil), SessionName)
	a.NoError(err)

	firstReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-concurrent&state=state_ONE", nil)
	a.NoError(err)
	a.NoError(sharedSession.Save(firstReq, httptest.NewRecorder()))
	_, err = GetAuthURL(httptest.NewRecorder(), firstReq)
	a.NoError(err)

	secondReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-concurrent&state=state_TWO", nil)
	a.NoError(err)
	a.NoError(sharedSession.Save(secondReq, httptest.NewRecorder()))
	_, err = GetAuthURL(httptest.NewRecorder(), secondReq)
	a.NoError(err)

	codeVerifiers := sharedSession.Values[PKCEVerifierSessionKey].(map[string]string)
	a.Len(codeVerifiers, 2)
	a.Contains(codeVerifiers, "state_ONE")
	a.Contains(codeVerifiers, "state_TWO")
	a.Contains(sharedSession.Values, "pkce-concurrent:state_ONE")
	a.Contains(sharedSession.Values, "pkce-concurrent:state_TWO")

	callbackReq, err := http.NewRequest(http.MethodGet,
		"/auth/callback?provider=pkce-concurrent&state=state_ONE&code=auth-code", nil)
	a.NoError(err)
	a.NoError(sharedSession.Save(callbackReq, httptest.NewRecorder()))
	_, err = CompleteUserAuth(httptest.NewRecorder(), callbackReq)
	a.NoError(err)

	a.NotContains(codeVerifiers, "state_ONE")
	a.Contains(codeVerifiers, "state_TWO")
	a.NotContains(sharedSession.Values, "pkce-concurrent:state_ONE")
	a.Contains(sharedSession.Values, "pkce-concurrent:state_TWO")
}

func Test_PKCEExpiredVerifierIsRemoved(t *testing.T) {
	a := assert.New(t)
	Store = NewProviderStore()

	provider := &pkceTestProvider{name: "pkce-expired"}
	goth.UseProviders(provider)

	originalGenerator := GenerateCodeVerifier
	GenerateCodeVerifier = func() string { return strings.Repeat("v", 43) }
	t.Cleanup(func() { GenerateCodeVerifier = originalGenerator })

	res := httptest.NewRecorder()
	beginReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-expired&state=state_EXPIRED", nil)
	a.NoError(err)
	_, err = GetAuthURL(res, beginReq)
	a.NoError(err)

	session, err := Store.Get(beginReq, SessionName)
	a.NoError(err)
	createdAt := session.Values[PKCEVerifierCreatedAtSessionKey].(map[string]time.Time)
	createdAt["state_EXPIRED"] = time.Now().Add(-2 * PKCEVerifierTTL)

	callbackReq, err := http.NewRequest(http.MethodGet,
		"/auth/callback?provider=pkce-expired&state=state_EXPIRED&code=auth-code", nil)
	a.NoError(err)
	a.NoError(session.Save(callbackReq, res))

	_, err = CompleteUserAuth(res, callbackReq)
	a.Error(err)
	a.Contains(err.Error(), "code_verifier")

	codeVerifiers := session.Values[PKCEVerifierSessionKey].(map[string]string)
	a.NotContains(codeVerifiers, "state_EXPIRED")
	a.NotContains(createdAt, "state_EXPIRED")
}

func Test_PKCEIsSkippedForProvidersWithoutState(t *testing.T) {
	a := assert.New(t)
	Store = NewProviderStore()

	provider := &pkceTestProvider{name: "pkce-stateless", stateless: true}
	goth.UseProviders(provider)

	res := httptest.NewRecorder()
	beginReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-stateless", nil)
	a.NoError(err)

	authURL, err := GetAuthURL(res, beginReq)
	a.NoError(err)
	parsedAuthURL, err := url.Parse(authURL)
	a.NoError(err)
	a.NotContains(parsedAuthURL.Query(), "code_challenge")
	a.NotContains(parsedAuthURL.Query(), "code_challenge_method")

	session, err := Store.Get(beginReq, SessionName)
	a.NoError(err)
	a.NotContains(session.Values, PKCEVerifierSessionKey)

	callbackReq, err := http.NewRequest(http.MethodGet,
		"/auth/callback?provider=pkce-stateless&code=auth-code&code_verifier=from-callback", nil)
	a.NoError(err)
	a.NoError(session.Save(callbackReq, res))

	user, err := CompleteUserAuth(res, callbackReq)
	a.NoError(err)
	a.Equal("PKCE User", user.Name)
	a.Empty(provider.lastParams.Get("code_verifier"))
}

func Test_PKCEWithCookieStore(t *testing.T) {
	a := assert.New(t)
	Store = sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { Store = NewProviderStore() })

	provider := &pkceTestProvider{name: "pkce-cookie"}
	goth.UseProviders(provider)

	originalGenerator := GenerateCodeVerifier
	GenerateCodeVerifier = func() string { return strings.Repeat("v", 43) }
	t.Cleanup(func() { GenerateCodeVerifier = originalGenerator })

	beginRes := httptest.NewRecorder()
	beginReq, err := http.NewRequest(http.MethodGet, "/auth?provider=pkce-cookie&state=state_COOKIE", nil)
	a.NoError(err)
	_, err = GetAuthURL(beginRes, beginReq)
	a.NoError(err)

	callbackReq, err := http.NewRequest(http.MethodGet,
		"/auth/callback?provider=pkce-cookie&state=state_COOKIE&code=auth-code", nil)
	a.NoError(err)
	for _, cookie := range beginRes.Result().Cookies() {
		callbackReq.AddCookie(cookie)
	}

	callbackRes := httptest.NewRecorder()
	user, err := CompleteUserAuth(callbackRes, callbackReq)
	a.NoError(err)
	a.Equal("PKCE User", user.Name)
	a.Equal(strings.Repeat("v", 43), provider.lastParams.Get("code_verifier"))
}
