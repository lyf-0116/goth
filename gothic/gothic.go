/*
Package gothic wraps common behaviour when using Goth. This makes it quick, and easy, to get up
and running with Goth. Of course, if you want complete control over how things flow, in regard
to the authentication process, feel free and use Goth directly.

See https://github.com/markbates/goth/blob/master/examples/main.go to see this in action.
*/
package gothic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// SessionName is the key used to access the session store.
const SessionName = "_gothic_session"

const (
	// PKCEVerifierSessionKey is the session value containing the map of state
	// values to PKCE code verifiers for in-flight authorization requests.
	PKCEVerifierSessionKey = "_gothic_pkce"
	// PKCEVerifierCreatedAtSessionKey tracks when each code verifier was
	// created so expired authorization attempts can be discarded.
	PKCEVerifierCreatedAtSessionKey = "_gothic_pkce_created_at"
)

var (
	// GenerateCodeVerifier creates the PKCE code verifier for an authorization
	// request. It is a variable so tests and applications can provide their own
	// generator if necessary.
	GenerateCodeVerifier = oauth2.GenerateVerifier

	// PKCEVerifierTTL is how long an in-flight PKCE code verifier remains valid.
	PKCEVerifierTTL = 10 * time.Minute
)

// Store can/should be set by applications using gothic. The default is a cookie store.
var Store sessions.Store
var defaultStore sessions.Store

var keySet = false

type key int

// ProviderParamKey can be used as a key in context when passing in a provider
const ProviderParamKey key = iota

func init() {
	// The default gothic store serializes session.Values through gob. Register
	// the PKCE maps under gothic-specific names so cookie-backed sessions can
	// round-trip them without conflicting with application registrations.
	gob.RegisterName("gothic.pkceVerifiers", map[string]string{})
	gob.RegisterName("gothic.pkceVerifierCreatedAt", map[string]time.Time{})

	key := []byte(os.Getenv("SESSION_SECRET"))
	keySet = len(key) != 0

	cookieStore := sessions.NewCookieStore(key)
	cookieStore.Options.HttpOnly = true
	Store = cookieStore
	defaultStore = Store
}

/*
BeginAuthHandler is a convenience handler for starting the authentication process.
It expects to be able to get the name of the provider from the query parameters
as either "provider" or ":provider".

BeginAuthHandler will redirect the user to the appropriate authentication end-point
for the requested provider.

See https://github.com/markbates/goth/blob/master/examples/main.go to see this in action.
*/
func BeginAuthHandler(res http.ResponseWriter, req *http.Request) {
	url, err := GetAuthURL(res, req)
	if err != nil {
		res.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(res, err)
		return
	}

	http.Redirect(res, req, url, http.StatusTemporaryRedirect)
}

// SetState sets the state string associated with the given request.
// If no state string is associated with the request, one will be generated.
// This state is sent to the provider and can be retrieved during the
// callback.
var SetState = func(req *http.Request) string {
	state := req.URL.Query().Get("state")
	if len(state) > 0 {
		return state
	}

	// If a state query param is not passed in, generate a random
	// base64-encoded nonce so that the state on the auth URL
	// is unguessable, preventing CSRF attacks, as described in
	//
	// https://auth0.com/docs/protocols/oauth2/oauth-state#keep-reading
	nonceBytes := make([]byte, 64)
	_, err := io.ReadFull(rand.Reader, nonceBytes)
	if err != nil {
		panic("gothic: source of randomness unavailable: " + err.Error())
	}
	return base64.URLEncoding.EncodeToString(nonceBytes)
}

// GetState gets the state returned by the provider during the callback.
// This is used to prevent CSRF attacks, see
// http://tools.ietf.org/html/rfc6749#section-10.12
var GetState = func(req *http.Request) string {
	params := req.URL.Query()
	if params.Encode() == "" && req.Method == http.MethodPost {
		return req.FormValue("state")
	}
	return params.Get("state")
}

/*
GetAuthURL starts the authentication process with the requested provided.
It will return a URL that should be used to send users to.

It expects to be able to get the name of the provider from the query parameters
as either "provider" or ":provider".

I would recommend using the BeginAuthHandler instead of doing all of these steps
yourself, but that's entirely up to you.
*/
func GetAuthURL(res http.ResponseWriter, req *http.Request) (string, error) {
	if !keySet && defaultStore == Store {
		fmt.Println("goth/gothic: no SESSION_SECRET environment variable is set. The default cookie store is not available and any calls will fail. Ignore this warning if you are using a different store.")
	}

	providerName, err := GetProviderName(req)
	if err != nil {
		return "", err
	}

	provider, err := goth.GetProvider(providerName)
	if err != nil {
		return "", err
	}

	state := SetState(req)
	sess, err := provider.BeginAuth(state)
	if err != nil {
		return "", err
	}

	authURL, err := sess.GetAuthURL()
	if err != nil {
		return "", err
	}

	// Only providers that carry an OAuth state parameter take part in PKCE.
	// This leaves OAuth 1.0a and OpenID providers that do not understand these
	// extra query parameters untouched.
	var codeVerifier string
	authState := state
	if parsedAuthURL, parseErr := url.Parse(authURL); parseErr == nil && parsedAuthURL.Query().Get("state") != "" {
		authState = parsedAuthURL.Query().Get("state")
		codeVerifier = GenerateCodeVerifier()

		query := parsedAuthURL.Query()
		query.Set("code_challenge", oauth2.S256ChallengeFromVerifier(codeVerifier))
		query.Set("code_challenge_method", "S256")
		parsedAuthURL.RawQuery = query.Encode()
		authURL = parsedAuthURL.String()

		if verifierSession, ok := sess.(goth.CodeVerifierSession); ok {
			verifierSession.SetCodeVerifier(codeVerifier)
		}
	}

	session, err := getSessionFromStore(req)
	if err != nil {
		return "", err
	}

	now := time.Now()
	purgeExpiredCodeVerifiers(session, now)

	storedKey := providerName
	if codeVerifier != "" {
		storedKey = sessionKey(providerName, authState)
		storeCodeVerifier(session, authState, codeVerifier, now)
	}

	marshaledSession := sess.Marshal()
	if err := updateSessionValue(session, storedKey, marshaledSession); err != nil {
		return "", err
	}

	// Keep the legacy provider-only key available for callers that used
	// GetFromSession(providerName, req). Callbacks for a specific state always
	// resolve the namespaced session instead.
	if storedKey != providerName {
		if err := updateSessionValue(session, providerName, marshaledSession); err != nil {
			return "", err
		}
	}

	err = session.Save(req, res)

	if err != nil {
		return "", err
	}

	return authURL, nil
}

/*
CompleteUserAuth does what it says on the tin. It completes the authentication
process and fetches all the basic information about the user from the provider.

It expects to be able to get the name of the provider from the query parameters
as either "provider" or ":provider".

See https://github.com/markbates/goth/blob/master/examples/main.go to see this in action.
*/
var CompleteUserAuth = func(res http.ResponseWriter, req *http.Request) (goth.User, error) {
	if !keySet && defaultStore == Store {
		fmt.Println("goth/gothic: no SESSION_SECRET environment variable is set. The default cookie store is not available and any calls will fail. Ignore this warning if you are using a different store.")
	}

	providerName, err := GetProviderName(req)
	if err != nil {
		return goth.User{}, err
	}

	provider, err := goth.GetProvider(providerName)
	if err != nil {
		return goth.User{}, err
	}

	session, err := getSessionFromStore(req)
	if err != nil {
		return goth.User{}, err
	}
	defer func() {
		_ = session.Save(req, res)
	}()

	now := time.Now()
	purgeExpiredCodeVerifiers(session, now)

	state := GetState(req)
	storedKey := sessionKey(providerName, state)
	value, err := getSessionValue(session, storedKey)
	if err != nil {
		// Backwards compatibility for sessions stored under the legacy
		// provider-only key, including stateless providers.
		value, err = getSessionValue(session, providerName)
		if err != nil {
			return goth.User{}, err
		}
		storedKey = providerName
	}

	sess, err := provider.UnmarshalSession(value)
	if err != nil {
		return goth.User{}, err
	}

	err = validateState(req, sess)
	if err != nil {
		return goth.User{}, err
	}

	params := requestParams(req)
	codeVerifier := ""
	if state != "" {
		codeVerifier, err = takeCodeVerifier(session, state, now)
		if err != nil {
			return goth.User{}, err
		}

		// Providers that retain the verifier on their session use it directly
		// during Exchange. The wrapped params also support providers that
		// consume code_verifier through the Params interface.
		if verifierSession, ok := sess.(goth.CodeVerifierSession); ok {
			verifierSession.SetCodeVerifier(codeVerifier)
		}
	}
	params = codeVerifierParams{Params: params, codeVerifier: codeVerifier}

	defer func() {
		delete(session.Values, storedKey)
		deleteCodeVerifier(session, state)
		if legacyValue, ok := session.Values[providerName].(string); ok && legacyValue == value {
			delete(session.Values, providerName)
		}
	}()

	user, err := provider.FetchUser(sess)
	if err == nil {
		// user can be found with existing session data
		return user, err
	}

	// get new token and retry fetch
	_, err = sess.Authorize(provider, params)
	if err != nil {
		return goth.User{}, err
	}

	gu, err := provider.FetchUser(sess)
	return gu, err
}

type codeVerifierParams struct {
	goth.Params
	codeVerifier string
}

func (p codeVerifierParams) Get(key string) string {
	if key == "code_verifier" {
		return p.codeVerifier
	}
	return p.Params.Get(key)
}

func requestParams(req *http.Request) goth.Params {
	params := req.URL.Query()
	if params.Encode() == "" && req.Method == http.MethodPost {
		req.ParseForm()
		params = req.Form
	}
	return params
}

func sessionKey(providerName, state string) string {
	if state == "" {
		return providerName
	}
	return providerName + ":" + state
}

func storeCodeVerifier(session *sessions.Session, state, codeVerifier string, now time.Time) {
	codeVerifiers := codeVerifierMap(session)
	codeVerifiers[state] = codeVerifier

	createdAt := codeVerifierCreatedAtMap(session)
	createdAt[state] = now
}

func takeCodeVerifier(session *sessions.Session, state string, now time.Time) (string, error) {
	purgeExpiredCodeVerifiers(session, now)

	codeVerifiers := codeVerifierMap(session)
	codeVerifier, ok := codeVerifiers[state]
	if !ok || codeVerifier == "" {
		return "", fmt.Errorf("code_verifier not found for state %q", state)
	}

	if err := validateCodeVerifier(codeVerifier); err != nil {
		deleteCodeVerifier(session, state)
		return "", err
	}

	deleteCodeVerifier(session, state)
	return codeVerifier, nil
}

func deleteCodeVerifier(session *sessions.Session, state string) {
	if state == "" {
		return
	}

	if codeVerifiers, ok := session.Values[PKCEVerifierSessionKey].(map[string]string); ok {
		delete(codeVerifiers, state)
	}
	if createdAt, ok := session.Values[PKCEVerifierCreatedAtSessionKey].(map[string]time.Time); ok {
		delete(createdAt, state)
	}
}

func purgeExpiredCodeVerifiers(session *sessions.Session, now time.Time) {
	codeVerifiers, ok := session.Values[PKCEVerifierSessionKey].(map[string]string)
	if !ok {
		return
	}

	createdAt, ok := session.Values[PKCEVerifierCreatedAtSessionKey].(map[string]time.Time)
	if !ok {
		return
	}

	var expiredStates []string
	for state, created := range createdAt {
		if PKCEVerifierTTL <= 0 || now.Sub(created) > PKCEVerifierTTL {
			delete(codeVerifiers, state)
			delete(createdAt, state)
			expiredStates = append(expiredStates, state)
		}
	}

	for key := range session.Values {
		keyString, ok := key.(string)
		if !ok {
			continue
		}
		for _, state := range expiredStates {
			if strings.HasSuffix(keyString, ":"+state) {
				delete(session.Values, key)
				break
			}
		}
	}
}

func codeVerifierMap(session *sessions.Session) map[string]string {
	if codeVerifiers, ok := session.Values[PKCEVerifierSessionKey].(map[string]string); ok {
		return codeVerifiers
	}

	codeVerifiers := make(map[string]string)
	session.Values[PKCEVerifierSessionKey] = codeVerifiers
	return codeVerifiers
}

func codeVerifierCreatedAtMap(session *sessions.Session) map[string]time.Time {
	if createdAt, ok := session.Values[PKCEVerifierCreatedAtSessionKey].(map[string]time.Time); ok {
		return createdAt
	}

	createdAt := make(map[string]time.Time)
	session.Values[PKCEVerifierCreatedAtSessionKey] = createdAt
	return createdAt
}

func validateCodeVerifier(codeVerifier string) error {
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return fmt.Errorf("invalid code_verifier: length must be between 43 and 128 characters")
	}

	for _, char := range codeVerifier {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-', char == '.', char == '_', char == '~':
		default:
			return fmt.Errorf("invalid code_verifier: contains an invalid character")
		}
	}

	return nil
}

// validateState ensures that the state token param from the original
// AuthURL matches the one included in the current (callback) request.
func validateState(req *http.Request, sess goth.Session) error {
	rawAuthURL, err := sess.GetAuthURL()
	if err != nil {
		return err
	}

	authURL, err := url.Parse(rawAuthURL)
	if err != nil {
		return err
	}

	reqState := GetState(req)

	originalState := authURL.Query().Get("state")
	if originalState != "" && (originalState != reqState) {
		return errors.New("state token mismatch")
	}
	return nil
}

// Logout invalidates a user session.
func Logout(res http.ResponseWriter, req *http.Request) error {
	session, err := Store.Get(req, SessionName)
	if err != nil {
		return err
	}
	session.Options.MaxAge = -1
	session.Values = make(map[interface{}]interface{})
	err = session.Save(req, res)
	if err != nil {
		return errors.New("Could not delete user session ")
	}
	return nil
}

// GetContextWithProvider returns a new request context containing the provider
func GetContextWithProvider(req *http.Request, provider string) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), ProviderParamKey, provider))
}

func getSessionFromStore(req *http.Request) (*sessions.Session, error) {
	session, err := Store.Get(req, SessionName)
	if err == nil && session != nil {
		return session, nil
	}

	session, newErr := Store.New(req, SessionName)
	if newErr != nil {
		if err != nil {
			return nil, err
		}
		return nil, newErr
	}
	return session, nil
}

// StoreInSession stores a specified key/value pair in the session.
func StoreInSession(key string, value string, req *http.Request, res http.ResponseWriter) error {
	session, err := getSessionFromStore(req)
	if err != nil {
		return err
	}

	if err := updateSessionValue(session, key, value); err != nil {
		return err
	}

	return session.Save(req, res)
}

// GetFromSession retrieves a previously-stored value from the session.
// If no value has previously been stored at the specified key, it will return an error.
func GetFromSession(key string, req *http.Request) (string, error) {
	session, _ := Store.Get(req, SessionName)
	if session == nil {
		return "", errors.New("could not find a matching session for this request")
	}
	value, err := getSessionValue(session, key)
	if err != nil {
		return "", errors.New("could not find a matching session for this request")
	}

	return value, nil
}

func getSessionValue(session *sessions.Session, key string) (string, error) {
	value := session.Values[key]
	if value == nil {
		return "", fmt.Errorf("could not find a matching session for this request")
	}

	valueString, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("could not find a matching session for this request")
	}

	rdata := strings.NewReader(valueString)
	r, err := gzip.NewReader(rdata)
	if err != nil {
		return "", err
	}
	s, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}

	return string(s), nil
}

func updateSessionValue(session *sessions.Session, key, value string) error {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(value)); err != nil {
		return err
	}
	if err := gz.Flush(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}

	session.Values[key] = b.String()
	return nil
}
