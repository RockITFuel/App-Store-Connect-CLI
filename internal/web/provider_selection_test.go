package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func providerSelectionTestInfo() *sessionInfo {
	return &sessionInfo{
		Provider: sessionProviderInfo{ProviderID: 1, PublicProviderID: "ONE1", Name: "Example One"},
		AvailableProviders: []sessionProviderInfo{
			{ProviderID: 1, PublicProviderID: "ONE1", Name: "Example One"},
			{ProviderID: 2, PublicProviderID: "TWO1", Name: "Example Two B.V."},
			{ProviderID: 3, PublicProviderID: "DUP1", Name: "Twin"},
			{ProviderID: 4, PublicProviderID: "DUP2", Name: "twin"},
		},
	}
}

func TestResolveProviderSelectionByName(t *testing.T) {
	info := providerSelectionTestInfo()
	got, err := resolveProviderSelection(info, ProviderSelection{ProviderName: " example two b.v. "})
	if err != nil || got.ProviderID != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	got, err = resolveProviderSelection(info, ProviderSelection{ProviderName: "Example Two B.V.", PublicProviderID: "TWO1"})
	if err != nil || got.ProviderID != 2 {
		t.Fatalf("name plus matching ID: got %+v, %v", got, err)
	}
	for _, tc := range []struct {
		selection ProviderSelection
		want      string
	}{
		{ProviderSelection{ProviderName: "Nope"}, "did not match any available providers"},
		{ProviderSelection{ProviderName: "Twin"}, "matches several providers"},
		{ProviderSelection{ProviderName: "Example Two B.V.", PublicProviderID: "ONE1"}, "provider selection mismatch"},
	} {
		_, err := resolveProviderSelection(info, tc.selection)
		if !errors.Is(err, ErrInvalidProviderSelection) || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%+v: error = %v, want %q", tc.selection, err, tc.want)
		}
	}
}

func TestListSessionProvidersMarksCurrent(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, []byte(`{"provider":{"providerId":1,"publicProviderId":"ONE1","name":"Example One"},"availableProviders":[{"providerId":1,"publicProviderId":"ONE1","name":"Example One"},{"providerId":2,"publicProviderId":"TWO1","name":"Example Two B.V."}],"user":{"emailAddress":"user@example.com"}}`), nil), nil
	})}
	providers, err := ListSessionProviders(context.Background(), &AuthSession{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 2 || !providers[0].Current || providers[1].Current || providers[1].Name != "Example Two B.V." || providers[1].PublicProviderID != "TWO1" {
		t.Fatalf("providers = %+v", providers)
	}
}

func TestSelectProviderByTeamID(t *testing.T) {
	const session = `{"provider":{"providerId":2,"publicProviderId":"TWO1","name":"Example Works B.V."},"availableProviders":[` +
		`{"providerId":1,"publicProviderId":"ONE1","name":"Example Films B.V."},` +
		`{"providerId":2,"publicProviderId":"TWO1","name":"Example Works B.V."},` +
		`{"providerId":3,"publicProviderId":"DUP1","name":"Twin"},` +
		`{"providerId":4,"publicProviderId":"DUP2","name":"Twin"}],"user":{"emailAddress":"user@example.com"}}`
	const teams = `{"teams":[{"teamId":"6FAXYLS9YD","name":"Example Works B.V.","status":"active"},` +
		`{"teamId":"AAAAAAAAAA","name":"Example Films B.V.","status":"active"},` +
		`{"teamId":"TWINTEAM01","name":"Twin","status":"active"},` +
		`{"teamId":"NOPROVIDER","name":"Nobody","status":"active"}]}`

	for _, tc := range []struct {
		name      string
		selection ProviderSelection
		want      string
	}{
		{"match", ProviderSelection{TeamID: " 6faxyls9yd "}, ""},
		{"match with agreeing name", ProviderSelection{TeamID: "6FAXYLS9YD", ProviderName: "example works b.v."}, ""},
		{"unknown team", ProviderSelection{TeamID: "ZZZZZZZZZZ"}, "6FAXYLS9YD / Example Works B.V."},
		{"no provider with the team name", ProviderSelection{TeamID: "NOPROVIDER"}, "did not match any available providers"},
		{"several providers with the team name", ProviderSelection{TeamID: "TWINTEAM01"}, "matches several providers"},
		{"conflicts with provider-name", ProviderSelection{TeamID: "6FAXYLS9YD", ProviderName: "Twin"}, "not provider-name"},
		{"conflicts with public-provider-id", ProviderSelection{TeamID: "6FAXYLS9YD", PublicProviderID: "ONE1"}, "provider selection mismatch"},
		{"conflicts with provider-id", ProviderSelection{TeamID: "6FAXYLS9YD", ProviderID: 1}, "provider selection mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case developerPortalTeamsPath:
					return jsonResponse(http.StatusOK, []byte(teams), nil), nil
				case "/olympus/v1/session":
					if req.Method != http.MethodGet {
						t.Fatalf("unexpected %s %s: the selected provider is already current", req.Method, req.URL)
					}
					return jsonResponse(http.StatusOK, []byte(session), nil), nil
				}
				t.Fatalf("unexpected request %s %s", req.Method, req.URL)
				return nil, nil
			})}
			err := SelectProvider(context.Background(), &AuthSession{Client: client}, tc.selection)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("SelectProvider() error = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidProviderSelection) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want invalid selection containing %q", err, tc.want)
			}
		})
	}
}
