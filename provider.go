package goth

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	"golang.org/x/oauth2"
)

// Provider needs to be implemented for each 3rd party authentication provider
// e.g. Facebook, Twitter, etc...
type Provider interface {
	Name() string
	SetName(name string)
	BeginAuth(state string) (Session, error)
	UnmarshalSession(string) (Session, error)
	FetchUser(Session) (User, error)
	Debug(bool)
	RefreshToken(refreshToken string) (*oauth2.Token, error) // Get new access token based on the refresh token
	RefreshTokenAvailable() bool                             // Refresh token is provided by auth provider or not
}

// StatelessProvider is an optional interface implemented by providers whose
// authorization flow does not support the OAuth 2.0 "state" parameter, for
// example OAuth 1.0a providers (which bind the request token instead) or
// OpenID 2.0 providers. Providers that do not implement this interface are
// considered stateful: gothic requires a non-empty state on the authorization
// URL and validates the state returned by the callback against the session
// that initiated the flow.
type StatelessProvider interface {
	Provider

	// SupportsState reports whether the provider carries an OAuth "state"
	// parameter through its authorization flow. Returning false opts the
	// provider out of state generation and validation.
	SupportsState() bool
}

// ProviderSupportsState reports whether the given provider participates in
// OAuth state validation. A provider is assumed to support state unless it
// explicitly implements StatelessProvider and opts out.
func ProviderSupportsState(provider Provider) bool {
	if sp, ok := provider.(StatelessProvider); ok {
		return sp.SupportsState()
	}
	return true
}

const NoAuthUrlErrorMessage = "an AuthURL has not been set"

// Providers is the list of known/available providers.
type Providers map[string]Provider

var (
	providersHat sync.RWMutex
	providers    = Providers{}
)

// UseProviders adds a list of available providers for use with Goth.
// Can be called multiple times. If you pass the same provider more
// than once, the last will be used.
func UseProviders(viders ...Provider) {
	providersHat.Lock()
	defer providersHat.Unlock()

	for _, provider := range viders {
		providers[provider.Name()] = provider
	}
}

// GetProviders returns a list of all the providers currently in use.
func GetProviders() Providers {
	return providers
}

// GetProvider returns a previously created provider. If Goth has not
// been told to use the named provider it will return an error.
func GetProvider(name string) (Provider, error) {
	providersHat.RLock()
	provider := providers[name]
	providersHat.RUnlock()
	if provider == nil {
		return nil, fmt.Errorf("no provider for %s exists", name)
	}
	return provider, nil
}

// ClearProviders will remove all providers currently in use.
// This is useful, mostly, for testing purposes.
func ClearProviders() {
	providersHat.Lock()
	defer providersHat.Unlock()

	providers = Providers{}
}

// ContextForClient provides a context for use with oauth2.
func ContextForClient(h *http.Client) context.Context {
	if h == nil {
		return oauth2.NoContext
	}
	return context.WithValue(oauth2.NoContext, oauth2.HTTPClient, h)
}

// HTTPClientWithFallBack to be used in all fetch operations.
func HTTPClientWithFallBack(h *http.Client) *http.Client {
	if h != nil {
		return h
	}
	return http.DefaultClient
}
