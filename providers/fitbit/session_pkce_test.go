package fitbit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

func TestAuthorizeUsesSessionCodeVerifier(t *testing.T) {
	a := assert.New(t)

	var tokenRequest url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.NoError(r.ParseForm())
		tokenRequest = r.Form
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"access-token","token_type":"Bearer","expires_in":3600,"user_id":"user-id"}`)
	}))
	defer server.Close()

	provider := &Provider{
		HTTPClient:   server.Client(),
		providerName: "fitbit",
		config: &oauth2.Config{
			ClientID:     "client-id",
			ClientSecret: "client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://www.fitbit.com/oauth2/authorize",
				TokenURL: server.URL,
			},
		},
	}

	verifier := strings.Repeat("v", 43)
	session := &Session{AuthURL: "https://www.fitbit.com/oauth2/authorize", CodeVerifier: verifier}
	params := url.Values{
		"code":          {"auth-code"},
		"code_verifier": {"from-callback"},
	}

	_, err := session.Authorize(provider, params)
	a.NoError(err)
	a.Equal(verifier, tokenRequest.Get("code_verifier"))
}
