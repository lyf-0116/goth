package gothic

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/markbates/goth/providers/faux"
	"github.com/markbates/goth/providers/fauxstateless"
	"github.com/stretchr/testify/assert"
)

// Test_ValidateStateRejectsEmptyValues exercises the state comparison
// directly, including the cases where a legacy provider-keyed session still
// exists and the request reaches validateState with an empty state.
func Test_ValidateStateRejectsEmptyValues(t *testing.T) {
	a := assert.New(t)

	provider := &faux.Provider{}

	// A session whose authorization URL lost its state must never pass.
	req := httptest.NewRequest(http.MethodGet, "/auth/callback?provider=faux&state=state_REAL", nil)
	sessWithoutState := &faux.Session{AuthURL: "http://example.com/auth"}
	err := validateState(req, provider, sessWithoutState)
	a.Error(err)
	a.Contains(err.Error(), "state")

	// A callback without a state must be rejected even when the original
	// authorization URL carried one.
	emptyStateReq := httptest.NewRequest(http.MethodGet, "/auth/callback?provider=faux", nil)
	sessWithState := &faux.Session{AuthURL: "http://example.com/auth?state=state_REAL"}
	err = validateState(emptyStateReq, provider, sessWithState)
	a.Error(err)
	a.Contains(err.Error(), "state")

	// Matching states pass.
	matchingReq := httptest.NewRequest(http.MethodGet, "/auth/callback?provider=faux&state=state_REAL", nil)
	err = validateState(matchingReq, provider, sessWithState)
	a.NoError(err)

	// Stateless providers opt out of state validation entirely.
	err = validateState(emptyStateReq, &fauxstateless.Provider{}, &fauxstateless.Session{AuthURL: "http://example.com/auth"})
	a.NoError(err)
}

// Test_SessionKey namespaces in-flight sessions by state while keeping the
// provider-only key for stateless providers.
func Test_SessionKey(t *testing.T) {
	a := assert.New(t)

	a.Equal("faux", sessionKey("faux", ""))
	a.Equal("faux:state_REAL", sessionKey("faux", "state_REAL"))
}
