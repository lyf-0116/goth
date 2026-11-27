package tiktok

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/markbates/goth"
)

// Session stores data during the auth process with TikTok
type Session struct {
	goth.SessionBase[goth.FullSessionFields]
	OpenID           string
	RefreshExpiresAt time.Time
}

var _ goth.Session = &Session{}

// Authorize the session with TikTok and return the access token to be stored for future use. Note that
// we call the endpoints directly vs calling *oauth2.Config.Exchange() due to inconsistent TikTok param names.
func (s *Session) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p := provider.(*Provider)

	// Set up the url params to post to get a new access token from a code
	v := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {params.Get("code")},
	}
	if p.config.RedirectURL != "" {
		v.Set("redirect_uri", p.config.RedirectURL)
	}

	req, err := http.NewRequest(http.MethodPost, endpointToken, nil)
	if err != nil {
		return "", err
	}
	v.Add("client_key", p.config.ClientID)
	v.Add("client_secret", p.config.ClientSecret)

	req.URL.RawQuery = v.Encode()
	response, err := p.GetClient().Do(req)
	if err != nil {
		return "", err
	}

	tokenResp := struct {
		Data struct {
			OpenID           string `json:"open_id"`
			Scope            string `json:"scope"`
			AccessToken      string `json:"access_token"`
			ExpiresIn        int64  `json:"expires_in"`
			RefreshToken     string `json:"refresh_token"`
			RefreshExpiresIn int64  `json:"refresh_expires_in"`
		} `json:"data"`
	}{}

	// Get the body bytes in case we have to parse an error response
	bodyBytes, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()

	err = json.Unmarshal(bodyBytes, &tokenResp)
	if err != nil {
		return "", err
	}

	// If we do not have an access token we assume we have an error response payload
	if tokenResp.Data.AccessToken == "" {
		return "", handleErrorResponse(bodyBytes)
	}

	// Create and Bind the Access Token
	s.AccessToken = tokenResp.Data.AccessToken
	s.ExpiresAt = time.Now().UTC().Add(time.Second * time.Duration(tokenResp.Data.ExpiresIn))
	s.OpenID = tokenResp.Data.OpenID
	s.RefreshToken = tokenResp.Data.RefreshToken
	s.RefreshExpiresAt = time.Now().UTC().Add(time.Second * time.Duration(tokenResp.Data.RefreshExpiresIn))
	return s.AccessToken, nil
}

func (s Session) Marshal() string {
	value := struct {
		AuthURL          string    `json:"AuthURL"`
		AccessToken      string    `json:"AccessToken"`
		ExpiresAt        time.Time `json:"ExpiresAt"`
		OpenID           string    `json:"OpenID"`
		RefreshToken     string    `json:"RefreshToken"`
		RefreshExpiresAt time.Time `json:"RefreshExpiresAt"`
	}{s.AuthURL, s.AccessToken, s.ExpiresAt, s.OpenID, s.RefreshToken, s.RefreshExpiresAt}
	b, _ := json.Marshal(value)
	return string(b)
}

func (s Session) String() string {
	return s.Marshal()
}

// UnmarshalSession will unmarshal a JSON string into a session.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	session := &Session{}
	err := goth.UnmarshalSession(data, session)
	return session, err
}
