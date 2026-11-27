package gothic_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	. "github.com/markbates/goth/gothic"
	"github.com/markbates/goth/providers/faux"
	"github.com/markbates/goth/providers/fauxstateless"
	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

type mapKey struct {
	r *http.Request
	n string
}

type ProviderStore struct {
	Store map[mapKey]*sessions.Session
}

func NewProviderStore() *ProviderStore {
	return &ProviderStore{map[mapKey]*sessions.Session{}}
}

func (p ProviderStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	s := p.Store[mapKey{r, name}]
	if s == nil {
		s, err := p.New(r, name)
		return s, err
	}
	return s, nil
}

func (p ProviderStore) New(r *http.Request, name string) (*sessions.Session, error) {
	s := sessions.NewSession(p, name)
	s.Options = &sessions.Options{
		Path:   "/",
		MaxAge: 86400 * 30,
	}
	p.Store[mapKey{r, name}] = s
	return s, nil
}

func (p ProviderStore) Save(r *http.Request, w http.ResponseWriter, s *sessions.Session) error {
	p.Store[mapKey{r, s.Name()}] = s
	return nil
}

var (
	fauxProvider          goth.Provider
	fauxStatelessProvider goth.Provider
)

func init() {
	Store = NewProviderStore()
	fauxProvider = &faux.Provider{}
	fauxStatelessProvider = &fauxstateless.Provider{}
	goth.UseProviders(fauxProvider, fauxStatelessProvider)
}

func Test_BeginAuthHandler(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth?provider=faux", nil)
	a.NoError(err)

	BeginAuthHandler(res, req)

	sess, err := Store.Get(req, SessionName)
	if err != nil {
		t.Fatalf("error getting faux Gothic session: %v", err)
	}

	authURL := res.Header().Get("Location")
	parsedAuthURL, err := url.Parse(authURL)
	a.NoError(err)
	state := parsedAuthURL.Query().Get("state")
	a.NotEmpty(state)

	sessStr, ok := sess.Values["faux:"+state].(string)
	if !ok {
		t.Fatalf("Gothic session not stored as marshalled string; was %T (value %v)",
			sess.Values["faux:"+state], sess.Values["faux:"+state])
	}
	gothSession, err := fauxProvider.UnmarshalSession(ungzipString(sessStr))
	if err != nil {
		t.Fatalf("error unmarshalling faux Gothic session: %v", err)
	}
	au, _ := gothSession.GetAuthURL()

	a.Equal(http.StatusTemporaryRedirect, res.Code)
	a.Contains(res.Body.String(),
		fmt.Sprintf(`<a href="%s">Temporary Redirect</a>`, html.EscapeString(au)))
}

func Test_GetAuthURL(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth?provider=faux", nil)
	a.NoError(err)

	u, err := GetAuthURL(res, req)
	a.NoError(err)

	// Check that we get the correct auth URL with a state parameter
	parsed, err := url.Parse(u)
	a.NoError(err)
	a.Equal("http", parsed.Scheme)
	a.Equal("example.com", parsed.Host)
	q := parsed.Query()
	a.Contains(q, "client_id")
	a.Equal("code", q.Get("response_type"))
	a.NotZero(q, "state")

	// Check that if we run GetAuthURL on another request, that request's
	// auth URL has a different state from the previous one.
	req2, err := http.NewRequest("GET", "/auth?provider=faux", nil)
	a.NoError(err)
	url2, err := GetAuthURL(httptest.NewRecorder(), req2)
	a.NoError(err)
	parsed2, err := url.Parse(url2)
	a.NoError(err)
	a.NotEqual(parsed.Query().Get("state"), parsed2.Query().Get("state"))
}

func Test_CompleteUserAuth(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth/callback?provider=faux&state=state_REAL", nil)
	a.NoError(err)

	sess := faux.Session{Name: "Homer Simpson", Email: "homer@example.com", AuthURL: "http://example.com/auth?state=state_REAL"}
	session, _ := Store.Get(req, SessionName)
	session.Values["faux:state_REAL"] = gzipString(sess.Marshal())
	err = session.Save(req, res)
	a.NoError(err)

	user, err := CompleteUserAuth(res, req)
	a.NoError(err)

	a.Equal(user.Name, "Homer Simpson")
	a.Equal(user.Email, "homer@example.com")
}

func Test_CompleteUserAuthWithSessionDeducedProvider(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	// Intentionally omit a provider argument, force looking in session.
	req, err := http.NewRequest("GET", "/auth/callback?state=state_REAL", nil)
	a.NoError(err)

	sess := faux.Session{Name: "Homer Simpson", Email: "homer@example.com", AuthURL: "http://example.com/auth?state=state_REAL"}
	session, _ := Store.Get(req, SessionName)
	session.Values["faux:state_REAL"] = gzipString(sess.Marshal())
	err = session.Save(req, res)
	a.NoError(err)

	user, err := CompleteUserAuth(res, req)
	a.NoError(err)

	a.Equal(user.Name, "Homer Simpson")
	a.Equal(user.Email, "homer@example.com")
}

func Test_CompleteUserAuthWithContextParamProvider(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth/callback?state=state_REAL", nil)
	a.NoError(err)

	req = GetContextWithProvider(req, "faux")

	sess := faux.Session{Name: "Homer Simpson", Email: "homer@example.com", AuthURL: "http://example.com/auth?state=state_REAL"}
	session, _ := Store.Get(req, SessionName)
	session.Values["faux:state_REAL"] = gzipString(sess.Marshal())
	err = session.Save(req, res)
	a.NoError(err)

	user, err := CompleteUserAuth(res, req)
	a.NoError(err)

	a.Equal(user.Name, "Homer Simpson")
	a.Equal(user.Email, "homer@example.com")
}

func Test_Logout(t *testing.T) {
	a := assert.New(t)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth/callback?provider=faux&state=state_REAL", nil)
	a.NoError(err)

	sess := faux.Session{Name: "Homer Simpson", Email: "homer@example.com", AuthURL: "http://example.com/auth?state=state_REAL"}
	session, _ := Store.Get(req, SessionName)
	session.Values["faux:state_REAL"] = gzipString(sess.Marshal())
	err = session.Save(req, res)
	a.NoError(err)

	user, err := CompleteUserAuth(res, req)
	a.NoError(err)

	a.Equal(user.Name, "Homer Simpson")
	a.Equal(user.Email, "homer@example.com")
	err = Logout(res, req)
	a.NoError(err)
	session, _ = Store.Get(req, SessionName)
	a.Equal(session.Values, make(map[interface{}]interface{}))
	a.Equal(session.Options.MaxAge, -1)
}

func Test_SetState(t *testing.T) {
	a := assert.New(t)

	req, _ := http.NewRequest("GET", "/auth?state=state", nil)
	a.Equal(SetState(req), "state")
}

func Test_GetState(t *testing.T) {
	a := assert.New(t)

	req, _ := http.NewRequest("GET", "/auth?state=state", nil)
	a.Equal(GetState(req), "state")
}

func Test_StateValidation(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth?provider=faux&state=state_REAL", nil)
	a.NoError(err)

	BeginAuthHandler(res, req)
	session, _ := Store.Get(req, SessionName)

	// Assert that matching states will return a nil error
	req, _ = http.NewRequest("GET", "/auth/callback?provider=faux&state=state_REAL", nil)
	session.Save(req, res)
	_, err = CompleteUserAuth(res, req)
	a.NoError(err)

	// Assert that mismatched states will return an error
	req, _ = http.NewRequest("GET", "/auth/callback?provider=faux&state=state_FAKE", nil)
	session.Save(req, res)
	_, err = CompleteUserAuth(res, req)
	a.Error(err)
}

func Test_AppleStateValidation(t *testing.T) {
	a := assert.New(t)
	appleStateValue := "xyz123-#"
	form := url.Values{}
	form.Add("state", appleStateValue)
	req, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Form = form
	a.Equal(appleStateValue, GetState(req))
}

// Test_StateValidationRejectsEmptyCallbackState ensures the callback can no
// longer succeed when the state parameter is missing, even if a session for
// the provider exists. This guards against the login-CSRF attack where an
// attacker feeds their own authorization code to a victim.
func Test_StateValidationRejectsEmptyCallbackState(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	res := httptest.NewRecorder()

	beginReq, err := http.NewRequest("GET", "/auth?provider=faux&state=state_REAL", nil)
	a.NoError(err)
	_, err = GetAuthURL(res, beginReq)
	a.NoError(err)
	session, _ := Store.Get(beginReq, SessionName)

	// Callback without any state parameter must be rejected.
	req, _ := http.NewRequest("GET", "/auth/callback?provider=faux", nil)
	session.Save(req, res)
	_, err = CompleteUserAuth(res, req)
	a.Error(err)
	// It must fail closed: either the namespaced session cannot be resolved
	// without a state, or state validation itself rejects the empty value.
}

// Test_StatelessProviderSkipsStateValidation ensures providers whose flow
// predates or does not support the OAuth state parameter (OAuth 1.0a/OpenID
// style) keep working: no state is required on either leg of the flow.
func Test_StatelessProviderSkipsStateValidation(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	res := httptest.NewRecorder()

	beginReq, err := http.NewRequest("GET", "/auth?provider=fauxstateless", nil)
	a.NoError(err)
	authURL, err := GetAuthURL(res, beginReq)
	a.NoError(err)

	parsed, err := url.Parse(authURL)
	a.NoError(err)
	a.NotContains(parsed.Query(), "state")

	session, _ := Store.Get(beginReq, SessionName)
	// Stateless providers keep the legacy provider-only session key.
	_, ok := session.Values["fauxstateless"].(string)
	a.True(ok)

	callbackReq, _ := http.NewRequest("GET", "/auth/callback?provider=fauxstateless", nil)
	session.Save(callbackReq, res)
	user, err := CompleteUserAuth(res, callbackReq)
	a.NoError(err)
	a.Equal("fauxstateless", user.Provider)
}

// Test_GetAuthURLNamespacesSessionsByState verifies that two authorization
// flows started concurrently (for example in separate browser tabs) are stored
// independently instead of overwriting each other.
func Test_GetAuthURLNamespacesSessionsByState(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	res := httptest.NewRecorder()

	firstReq, err := http.NewRequest("GET", "/auth?provider=faux&state=state_TAB_1", nil)
	a.NoError(err)
	firstURL, err := GetAuthURL(res, firstReq)
	a.NoError(err)

	secondReq, err := http.NewRequest("GET", "/auth?provider=faux&state=state_TAB_2", nil)
	a.NoError(err)
	secondURL, err := GetAuthURL(res, secondReq)
	a.NoError(err)

	firstState := mustQueryState(t, firstURL)
	secondState := mustQueryState(t, secondURL)
	a.Equal("state_TAB_1", firstState)
	a.Equal("state_TAB_2", secondState)

	firstSession, _ := Store.Get(firstReq, SessionName)
	secondSession, _ := Store.Get(secondReq, SessionName)

	// Both flows must be present and resolve to distinct stored sessions.
	firstValue, firstOK := firstSession.Values["faux:state_TAB_1"].(string)
	secondValue, secondOK := secondSession.Values["faux:state_TAB_2"].(string)
	a.True(firstOK)
	a.True(secondOK)
	a.NotEqual(firstValue, secondValue)

	// A callback carrying the state of one tab must not resolve the other
	// tab's in-flight session.
	wrongCallback, _ := http.NewRequest("GET", "/auth/callback?provider=faux&state=state_TAB_2", nil)
	_, err = GetFromSession("faux:state_TAB_1", wrongCallback)
	a.Error(err)
}

// Test_StateBoundToInitiatingSession verifies that a state issued for one
// session cannot be replayed against a different session: each callback is
// bound to the exact session that initiated the flow.
func Test_StateBoundToInitiatingSession(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	res := httptest.NewRecorder()

	victimReq, err := http.NewRequest("GET", "/auth?provider=faux&state=state_VICTIM", nil)
	a.NoError(err)
	_, err = GetAuthURL(res, victimReq)
	a.NoError(err)

	attackerReq, err := http.NewRequest("GET", "/auth?provider=faux&state=state_ATTACKER", nil)
	a.NoError(err)
	_, err = GetAuthURL(res, attackerReq)
	a.NoError(err)

	victimSession, _ := Store.Get(victimReq, SessionName)
	attackerSession, _ := Store.Get(attackerReq, SessionName)

	// The victim's session holds only its own namespaced entry.
	_, ok := victimSession.Values["faux:state_VICTIM"].(string)
	a.True(ok)
	_, ok = victimSession.Values["faux:state_ATTACKER"].(string)
	a.False(ok)

	// Replaying the attacker's state against the victim's session cannot
	// resolve any in-flight authorization.
	replayReq, _ := http.NewRequest("GET", "/auth/callback?provider=faux&state=state_ATTACKER", nil)
	victimSession.Save(replayReq, res)
	_, err = GetFromSession("faux:state_ATTACKER", replayReq)
	a.Error(err)

	// The attacker's own session resolves its own state but not the victim's.
	_, ok = attackerSession.Values["faux:state_ATTACKER"].(string)
	a.True(ok)
	_, ok = attackerSession.Values["faux:state_VICTIM"].(string)
	a.False(ok)
}

// Test_GetAuthURLRejectsProviderWithoutState verifies that a stateful provider
// whose authorization URL omits the state parameter fails at initiation
// rather than silently producing an unvalidatable callback.
func Test_GetAuthURLRejectsProviderWithoutState(t *testing.T) {
	a := assert.New(t)

	Store = NewProviderStore()
	stateless := &fauxstateless.Provider{}
	// Temporarily masquerade as a stateful provider by wrapping it, while its
	// BeginAuth still drops the state from the URL.
	goth.UseProviders(&statefulWithoutStateProvider{inner: stateless})
	defer goth.UseProviders(fauxProvider, fauxStatelessProvider)

	res := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/auth?provider=statefulwithoutstate&state=state_REAL", nil)
	a.NoError(err)
	_, err = GetAuthURL(res, req)
	a.Error(err)
	a.Contains(err.Error(), "state")
}

// statefulWithoutStateProvider wraps a provider but hides the
// SupportsState opt-out, so gothic treats it as a regular OAuth 2.0 provider
// even though its authorization URL never carries a state parameter.
type statefulWithoutStateProvider struct {
	inner *fauxstateless.Provider
}

func (p *statefulWithoutStateProvider) Name() string        { return "statefulwithoutstate" }
func (p *statefulWithoutStateProvider) SetName(name string) { p.inner.SetName(name) }
func (p *statefulWithoutStateProvider) BeginAuth(state string) (goth.Session, error) {
	return p.inner.BeginAuth(state)
}
func (p *statefulWithoutStateProvider) UnmarshalSession(data string) (goth.Session, error) {
	return p.inner.UnmarshalSession(data)
}
func (p *statefulWithoutStateProvider) FetchUser(session goth.Session) (goth.User, error) {
	return p.inner.FetchUser(session)
}
func (p *statefulWithoutStateProvider) Debug(debug bool) { p.inner.Debug(debug) }
func (p *statefulWithoutStateProvider) RefreshToken(token string) (*oauth2.Token, error) {
	return p.inner.RefreshToken(token)
}
func (p *statefulWithoutStateProvider) RefreshTokenAvailable() bool {
	return p.inner.RefreshTokenAvailable()
}

func mustQueryState(t *testing.T, rawURL string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	return parsed.Query().Get("state")
}

func gzipString(value string) string {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(value)); err != nil {
		return "err"
	}
	if err := gz.Flush(); err != nil {
		return "err"
	}
	if err := gz.Close(); err != nil {
		return "err"
	}

	return b.String()
}

func ungzipString(value string) string {
	rdata := strings.NewReader(value)
	r, err := gzip.NewReader(rdata)
	if err != nil {
		return "err"
	}
	s, err := io.ReadAll(r)
	if err != nil {
		return "err"
	}

	return string(s)
}
