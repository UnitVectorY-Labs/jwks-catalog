package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadProviderEvidence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data", "example")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("status.json", `{"oidc":{"status_code":200},"jwks":{"status_code":503}}`)
	write("oidc-headers.json", `{"X-Auth0-L":"[present]","x-auth0-requestid":"[present]"}`)
	write("jwks-headers.json", `{"X-Okta-Request-Id":"[present]"}`)
	service := Service{Id: "example", OpenIDConfiguration: "https://example.com/.well-known/openid-configuration", JWKSURI: "https://example.com/keys"}
	if err := loadProviderEvidence(&service, root); err != nil {
		t.Fatal(err)
	}
	if len(service.Providers) != 1 || service.Providers[0].ID != "auth0" || len(service.ProviderEvidence) != 2 {
		t.Fatalf("unexpected provider evidence: %#v", service)
	}
	for _, evidence := range service.ProviderEvidence {
		if evidence.URL != service.OpenIDConfiguration {
			t.Errorf("stale or wrong endpoint included: %#v", evidence)
		}
	}
	rows := providerEvidenceRows(service.ProviderEvidence)
	if len(rows) != 2 || !rows[0].OIDC || rows[0].OAuth || rows[0].JWKS || !rows[1].OIDC || rows[1].OAuth || rows[1].JWKS {
		t.Fatalf("unexpected evidence matrix: %#v", rows)
	}
}

func TestLoadMultipleProviderEvidence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data", "example")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"status.json":       `{"oidc":{"status_code":200},"oauth_authorization_server":{"status_code":200},"jwks":{"status_code":200}}`,
		"oidc-headers.json": `{"X-Sfdc-Edge-Cache":"[present]","X-ForgeRock-TransactionId":"[present]"}`,
		"oauth-authorization-server-headers.json": `{"X-Sfdc-Request-Id":"[present]"}`,
		"jwks-headers.json":                       `{"X-Okta-Request-Id":"[present]","X-Sfdc-Edge-Cache":"[present]"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	service := Service{Id: "example", OpenIDConfiguration: "https://example.com/oidc", OAuthAuthorizationServerURI: "https://example.com/oauth", JWKSURI: "https://example.com/keys"}
	if err := loadProviderEvidence(&service, root); err != nil {
		t.Fatal(err)
	}
	if len(service.Providers) != 3 || service.Providers[0].ID != "okta" || service.Providers[1].ID != "ping" || service.Providers[2].ID != "salesforce" {
		t.Fatalf("unexpected provider matches: %#v", service.Providers)
	}
	rows := providerEvidenceRows(service.ProviderEvidence)
	if len(rows) != 4 {
		t.Fatalf("unexpected rows: %#v", rows)
	}
	var edge *ProviderEvidenceRow
	for i := range rows {
		if rows[i].Header == "X-Sfdc-Edge-Cache" {
			edge = &rows[i]
		}
	}
	if edge == nil || edge.Provider != "Salesforce" || !edge.OIDC || edge.OAuth || !edge.JWKS {
		t.Fatalf("Salesforce evidence collapsed incorrectly: %#v", edge)
	}
}

func TestIsPostQuantumKey(t *testing.T) {
	tests := []struct {
		kty  string
		alg  string
		want bool
	}{
		{"RSA", "RS256", false},
		{"EC", "ES256", false},
		{"OKP", "EdDSA", false},
		{"RSA", "", false},
		{"AKP", "ML-DSA-44", true},
		{"AKP", "", true},
		{"akp", "ml-dsa-65", true},
		{"", "ML-DSA-87", true},
		{"", "SLH-DSA-SHA2-128s", true},
		{"", "ML-KEM-768", true},
	}
	for _, tc := range tests {
		if got := isPostQuantumKey(tc.kty, tc.alg); got != tc.want {
			t.Errorf("isPostQuantumKey(%q, %q) = %v, want %v", tc.kty, tc.alg, got, tc.want)
		}
	}
}

func TestFormatInt(t *testing.T) {
	cases := map[int]string{
		0:       "0",
		7:       "7",
		999:     "999",
		1000:    "1,000",
		2561:    "2,561",
		105233:  "105,233",
		1234567: "1,234,567",
	}
	for in, want := range cases {
		if got := formatInt(in); got != want {
			t.Errorf("formatInt(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestComputeAlgorithmStats(t *testing.T) {
	services := []Service{
		{Id: "svc-rsa"},
		{Id: "svc-multi"},
		{Id: "svc-failed"},
		{Id: "svc-empty"},
	}
	keyData := map[string]serviceKeyData{
		"svc-rsa": {
			jwksOK:        true,
			inactiveTotal: 15,
			activeKeys: []KeyRecord{
				{Kty: "RSA", Alg: "RS256"},
				{Kty: "RSA", Alg: "RS256"},
			},
		},
		"svc-multi": {
			jwksOK:        true,
			inactiveTotal: 5,
			activeKeys: []KeyRecord{
				{Kty: "RSA", Alg: "RS256"},
				{Kty: "EC", Alg: "ES256"},
				{Kty: "OKP", Alg: ""},
			},
		},
		"svc-failed": {
			jwksOK:        false,
			inactiveTotal: 99,
			activeKeys: []KeyRecord{
				{Kty: "AKP", Alg: "ML-DSA-44"}, // Stale key from failed crawl must be ignored
			},
		},
		"svc-empty": {
			jwksOK:        true,
			inactiveTotal: 3,
			activeKeys:    nil,
		},
	}

	stats := computeAlgorithmStats(services, keyData)
	if !stats.Available {
		t.Fatalf("expected stats to be available")
	}
	if stats.SuccessfulCrawls != 3 {
		t.Errorf("SuccessfulCrawls = %d, want 3", stats.SuccessfulCrawls)
	}
	if stats.ServicesWithActiveKeys != 2 {
		t.Errorf("ServicesWithActiveKeys = %d, want 2", stats.ServicesWithActiveKeys)
	}
	if stats.MultiFamilyServices != 1 {
		t.Errorf("MultiFamilyServices = %d, want 1", stats.MultiFamilyServices)
	}
	if stats.ActiveKeyCount != 5 {
		t.Errorf("ActiveKeyCount = %d, want 5", stats.ActiveKeyCount)
	}
	if stats.RetiredKeyCount != 23 {
		t.Errorf("RetiredKeyCount = %d, want 23 (15+5+3)", stats.RetiredKeyCount)
	}
	if stats.PostQuantumServices != 0 || stats.PostQuantumKeys != 0 {
		t.Errorf("unexpected PQ counts: services=%d keys=%d", stats.PostQuantumServices, stats.PostQuantumKeys)
	}
	if len(stats.KeyFamilies) != 4 {
		t.Fatalf("KeyFamilies len = %d, want 4 (RSA, EC, OKP, PQC)", len(stats.KeyFamilies))
	}
	if stats.KeyFamilies[0].Code != "RSA" || stats.KeyFamilies[0].ServiceCount != 2 || stats.KeyFamilies[0].KeyCount != 3 {
		t.Errorf("unexpected RSA row: %#v", stats.KeyFamilies[0])
	}
	lastFamily := stats.KeyFamilies[len(stats.KeyFamilies)-1]
	if !lastFamily.IsPostQuantum || lastFamily.ServiceCount != 0 || lastFamily.KeyCount != 0 {
		t.Errorf("unexpected PQC row: %#v", lastFamily)
	}
	// Algorithms should contain RS256, ES256, and Unspecified
	if len(stats.Algorithms) != 3 {
		t.Fatalf("Algorithms len = %d, want 3: %#v", len(stats.Algorithms), stats.Algorithms)
	}
	if stats.Algorithms[0].Code != "RS256" || stats.Algorithms[0].ServiceCount != 2 || stats.Algorithms[0].KeyCount != 3 {
		t.Errorf("unexpected RS256 row: %#v", stats.Algorithms[0])
	}
	if stats.Algorithms[2].Label != "Unspecified" || stats.Algorithms[2].ServiceCount != 1 || stats.Algorithms[2].KeyCount != 1 {
		t.Errorf("unexpected Unspecified row: %#v", stats.Algorithms[2])
	}
}

func TestComputeAlgorithmStatsWithPostQuantum(t *testing.T) {
	services := []Service{{Id: "svc-pqc"}}
	keyData := map[string]serviceKeyData{
		"svc-pqc": {
			jwksOK: true,
			activeKeys: []KeyRecord{
				{Kty: "RSA", Alg: "RS256"},
				{Kty: "AKP", Alg: "ML-DSA-65"},
			},
		},
	}
	stats := computeAlgorithmStats(services, keyData)
	if stats.PostQuantumServices != 1 || stats.PostQuantumKeys != 1 {
		t.Fatalf("expected 1 PQ service and 1 PQ key, got services=%d keys=%d", stats.PostQuantumServices, stats.PostQuantumKeys)
	}
	if stats.MultiFamilyServices != 1 {
		t.Errorf("expected MultiFamilyServices=1 for hybrid RSA+AKP, got %d", stats.MultiFamilyServices)
	}
}

func TestLoadServiceKeyData(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "data", "example")
	keysDir := filepath.Join(base, "keys")
	if err := os.MkdirAll(keysDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "status.json"), []byte(`{"jwks":{"status_code":200}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "active.json"), []byte(`{"kty":"RSA","alg":"RS256","kid":"k1","first_observed":"2026-01-01T00:00:00Z"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "retired.json"), []byte(`{"kty":"RSA","alg":"RS256","kid":"k0","first_observed":"2025-01-01T00:00:00Z","last_observed":"2025-12-31T00:00:00Z"}`), 0644); err != nil {
		t.Fatal(err)
	}
	kd, err := loadServiceKeyData("example", root)
	if err != nil {
		t.Fatal(err)
	}
	if !kd.jwksOK {
		t.Errorf("expected jwksOK=true")
	}
	if len(kd.activeKeys) != 1 || len(kd.inactiveKeys) != 1 || kd.inactiveTotal != 1 {
		t.Fatalf("unexpected key data: %#v", kd)
	}
}

func TestProviderIconsExist(t *testing.T) {
	seenIDs := make(map[string]bool)
	for _, def := range providerDefinitions {
		if def.ID == "" || def.Name == "" || def.IconFile == "" {
			t.Fatalf("incomplete provider definition: %#v", def)
		}
		if seenIDs[def.ID] {
			t.Fatalf("duplicate provider ID: %s", def.ID)
		}
		seenIDs[def.ID] = true
		iconPath := filepath.Join("assets", "providers", def.IconFile)
		info, err := os.Stat(iconPath)
		if err != nil {
			t.Errorf("missing icon asset %s for provider %s: %v", iconPath, def.ID, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("empty icon asset %s for provider %s", iconPath, def.ID)
		}
	}
}

func TestLoadProviderEvidenceMetadataAndURLs(t *testing.T) {
	tests := []struct {
		name         string
		service      Service
		statusJSON   string
		oidcJSON     string
		oidcHeaders  string
		wantProvider string
	}{
		{
			name: "Auth0 via mfa_challenge_endpoint when headers stripped",
			service: Service{
				Id:                  "auth0-proxy",
				OpenIDConfiguration: "https://auth.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://auth.example.com/.well-known/jwks.json",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://auth.example.com/","mfa_challenge_endpoint":"https://auth.example.com/mfa/challenge"}`,
			wantProvider: "auth0",
		},
		{
			name: "Okta via /oauth2/v1/keys without header",
			service: Service{
				Id:                  "okta-path",
				OpenIDConfiguration: "https://login.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://login.example.com/oauth2/v1/keys",
			},
			statusJSON:   `{"oidc":{"status_code":403},"jwks":{"status_code":403}}`,
			wantProvider: "okta",
		},
		{
			name: "Okta id.okta.com hosted on Auth0 stays Auth0 only",
			service: Service{
				Id:                  "okta-id",
				OpenIDConfiguration: "https://id.okta.com/.well-known/openid-configuration",
				JWKSURI:             "https://id.okta.com/.well-known/jwks.json",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcHeaders:  `{"X-Auth0-L":"[present]","X-Auth0-RequestId":"[present]"}`,
			wantProvider: "auth0",
		},
		{
			name: "Shopify merchant issuer",
			service: Service{
				Id:                  "merchant-shop",
				OpenIDConfiguration: "https://shopify.com/authentication/123456/oauth/.well-known/openid-configuration",
				JWKSURI:             "https://shopify.com/authentication/123456/.well-known/jwks.json",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://shopify.com/authentication/123456","protected_resources":["https://shopify.com/123456"]}`,
			wantProvider: "shopify",
		},
		{
			name: "Duende IdentityServer via jwks path",
			service: Service{
				Id:                  "duende-svc",
				OpenIDConfiguration: "https://id.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://id.example.com/.well-known/openid-configuration/jwks",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://id.example.com","authorization_endpoint":"https://id.example.com/connect/authorize"}`,
			wantProvider: "duende",
		},
		{
			name: "PingFederate via ping metadata and /pf/JWKS",
			service: Service{
				Id:                  "pingfed-svc",
				OpenIDConfiguration: "https://sso.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://sso.example.com/pf/JWKS",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://sso.example.com","authorization_endpoint":"https://sso.example.com/as/authorization.oauth2","ping_end_session_endpoint":"https://sso.example.com/idp/startSLO.ping"}`,
			wantProvider: "ping",
		},
		{
			name: "Ory Hydra via credentials_endpoint_draft_00",
			service: Service{
				Id:                  "ory-svc",
				OpenIDConfiguration: "https://auth.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://auth.example.com/.well-known/jwks.json",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/oauth2/auth","end_session_endpoint":"https://auth.example.com/oauth2/sessions/logout","credentials_endpoint_draft_00":"https://auth.example.com/credentials"}`,
			wantProvider: "ory",
		},
		{
			name: "OpenIddict via Umbraco endpoints",
			service: Service{
				Id:                  "umbraco-svc",
				OpenIDConfiguration: "https://www.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://www.example.com/.well-known/jwks",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://www.example.com/","authorization_endpoint":"https://www.example.com/umbraco/delivery/api/v1/security/member/authorize"}`,
			wantProvider: "openiddict",
		},
		{
			name: "Doorkeeper via /oauth/discovery/keys",
			service: Service{
				Id:                  "doorkeeper-svc",
				OpenIDConfiguration: "https://app.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://app.example.com/oauth/discovery/keys",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://app.example.com","authorization_endpoint":"https://app.example.com/oauth/authorize"}`,
			wantProvider: "doorkeeper",
		},
		{
			name: "Salesforce via OIDC paths when Cloudflare strips headers",
			service: Service{
				Id:                  "sfdc-proxy",
				OpenIDConfiguration: "https://login.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://login.example.com/id/keys",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://login.example.com","authorization_endpoint":"https://login.example.com/services/oauth2/authorize"}`,
			wantProvider: "salesforce",
		},
		{
			name: "Shibboleth via /idp/profile/oidc/keyset",
			service: Service{
				Id:                  "shib-svc",
				OpenIDConfiguration: "https://idp.example.edu/.well-known/openid-configuration",
				JWKSURI:             "https://idp.example.edu/idp/profile/oidc/keyset",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://idp.example.edu","authorization_endpoint":"https://idp.example.edu/idp/profile/oidc/authorize"}`,
			wantProvider: "shibboleth",
		},
		{
			name: "Cloudflare Access via /cdn-cgi/access/certs",
			service: Service{
				Id:      "cf-access",
				JWKSURI: "https://team.cloudflareaccess.com/cdn-cgi/access/certs",
			},
			statusJSON:   `{"jwks":{"status_code":200}}`,
			wantProvider: "cloudflare",
		},
		{
			name: "WorkOS AuthKit via CSP and /oauth2/jwks",
			service: Service{
				Id:                  "workos-svc",
				OpenIDConfiguration: "https://auth.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://auth.example.com/oauth2/jwks",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/oauth2/authorize","token_endpoint":"https://auth.example.com/oauth2/token"}`,
			oidcHeaders:  `{"Content-Security-Policy":"frame-ancestors https://bolt.new https://lovable.dev https://replit.com https://riff.new https://v0.app"}`,
			wantProvider: "workos",
		},
		{
			name: "Spring Authorization Server",
			service: Service{
				Id:                  "spring-svc",
				OpenIDConfiguration: "https://auth.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://auth.example.com/oauth2/jwks",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/oauth2/authorize","token_endpoint":"https://auth.example.com/oauth2/token","end_session_endpoint":"https://auth.example.com/connect/logout"}`,
			wantProvider: "spring",
		},
		{
			name: "node-oidc-provider",
			service: Service{
				Id:                  "node-oidc",
				OpenIDConfiguration: "https://auth.example.com/.well-known/openid-configuration",
				JWKSURI:             "https://auth.example.com/jwks",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcJSON:     `{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/auth","token_endpoint":"https://auth.example.com/token","end_session_endpoint":"https://auth.example.com/session/end"}`,
			wantProvider: "node-oidc-provider",
		},
		{
			name: "Keycloak detection",
			service: Service{
				Id:                  "keycloak-svc",
				OpenIDConfiguration: "https://sso.example.com/realms/main/.well-known/openid-configuration",
				JWKSURI:             "https://sso.example.com/realms/main/protocol/openid-connect/certs",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			wantProvider: "keycloak",
		},
		{
			name: "Microsoft Entra ID via header",
			service: Service{
				Id:                  "entra-svc",
				OpenIDConfiguration: "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
				JWKSURI:             "https://login.microsoftonline.com/common/discovery/v2.0/keys",
			},
			statusJSON:   `{"oidc":{"status_code":200},"jwks":{"status_code":200}}`,
			oidcHeaders:  `{"X-Ms-Ests-Server":"[present]"}`,
			wantProvider: "entra",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "data", tc.service.Id)
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			write := func(name, body string) {
				if body == "" {
					return
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			write("status.json", tc.statusJSON)
			write("oidc.json", tc.oidcJSON)
			write("oidc-headers.json", tc.oidcHeaders)

			svc := tc.service
			if err := loadProviderEvidence(&svc, root); err != nil {
				t.Fatal(err)
			}
			if len(svc.Providers) != 1 || svc.Providers[0].ID != tc.wantProvider {
				t.Fatalf("got providers %#v, want [%s]", svc.Providers, tc.wantProvider)
			}
			if len(svc.ProviderEvidence) == 0 {
				t.Fatalf("expected evidence rows for %s", tc.wantProvider)
			}
		})
	}
}

func TestComputeProviderStatsThresholdAndPages(t *testing.T) {
	var services []Service
	keyData := make(map[string]serviceKeyData)

	// 5 Okta services -> listed individually in sidebar filter (>= SidebarProviderThreshold)
	for i := 0; i < SidebarProviderThreshold; i++ {
		id := "okta-" + string(rune('a'+i))
		services = append(services, Service{
			Id:                  id,
			Name:                "Okta " + id,
			OpenIDConfiguration: "https://" + id + ".example.com/.well-known/openid-configuration",
			Providers:           []DetectedProvider{{ID: "okta", Name: "Okta", IconFile: "okta.svg"}},
		})
		keyData[id] = serviceKeyData{
			jwksOK: true,
			activeKeys: []KeyRecord{
				{Kty: "RSA", Alg: "RS256", DaysActive: 100 + i*10},
			},
		}
	}
	// 2 Keycloak services -> grouped under Miscellaneous in sidebar filter (< SidebarProviderThreshold)
	for i := 0; i < 2; i++ {
		id := "kc-" + string(rune('a'+i))
		services = append(services, Service{
			Id:        id,
			Name:      "Keycloak " + id,
			Providers: []DetectedProvider{{ID: "keycloak", Name: "Keycloak", IconFile: "keycloak.svg"}},
		})
		keyData[id] = serviceKeyData{
			jwksOK: true,
			activeKeys: []KeyRecord{
				{Kty: "EC", Crv: "P-256", Alg: "ES256", DaysActive: 30},
			},
		}
	}
	// 1 unidentified service
	services = append(services, Service{Id: "custom", Name: "Custom"})

	stats, pages := computeProviderStats(services, keyData, true)
	if !stats.Available {
		t.Fatalf("expected stats to be available")
	}
	if stats.IdentifiedServices != 7 || stats.UnidentifiedServices != 1 || stats.MiscProviderServices != 2 {
		t.Fatalf("unexpected counts: identified=%d unidentified=%d misc=%d", stats.IdentifiedServices, stats.UnidentifiedServices, stats.MiscProviderServices)
	}
	if stats.ObservedProviderCount != 2 || len(stats.AllObservedProviders) != 2 {
		t.Fatalf("unexpected observed providers: %#v", stats.AllObservedProviders)
	}
	if len(stats.SidebarProviders) != 1 || stats.SidebarProviders[0].ID != "okta" {
		t.Fatalf("unexpected sidebar providers: %#v", stats.SidebarProviders)
	}
	oktaPage, ok := pages["okta"]
	if !ok || !oktaPage.InSidebarFilter || oktaPage.ServiceCount != SidebarProviderThreshold {
		t.Fatalf("unexpected okta page data: %#v", oktaPage)
	}
	kcPage, ok := pages["keycloak"]
	if !ok || kcPage.InSidebarFilter || kcPage.ServiceCount != 2 || kcPage.ECC256Services != 2 {
		t.Fatalf("unexpected keycloak page data: %#v", kcPage)
	}
}

func TestECC256DetectionAndCurveStats(t *testing.T) {
	if !isP256Key("EC", "P-256", "") || !isP256Key("EC", "", "ES256") || isP256Key("EC", "P-384", "ES384") {
		t.Fatalf("unexpected isP256Key results")
	}
	if !isECC256Key("OKP", "Ed25519", "EdDSA") || !isECC256Key("EC", "P-256", "ES256") || isECC256Key("RSA", "", "RS256") {
		t.Fatalf("unexpected isECC256Key results")
	}
	services := []Service{{Id: "s1"}, {Id: "s2"}}
	keyData := map[string]serviceKeyData{
		"s1": {jwksOK: true, activeKeys: []KeyRecord{{Kty: "EC", Crv: "P-256", Alg: "ES256"}}},
		"s2": {jwksOK: true, activeKeys: []KeyRecord{{Kty: "OKP", Crv: "Ed25519", Alg: "EdDSA"}, {Kty: "EC", Crv: "P-384", Alg: "ES384"}}},
	}
	stats := computeAlgorithmStats(services, keyData)
	if stats.P256Services != 1 || stats.P256Keys != 1 {
		t.Fatalf("unexpected P-256 stats: services=%d keys=%d", stats.P256Services, stats.P256Keys)
	}
	if stats.ECC256Services != 2 || stats.ECC256Keys != 2 {
		t.Fatalf("unexpected ECC-256 stats: services=%d keys=%d", stats.ECC256Services, stats.ECC256Keys)
	}
	if len(stats.Curves) != 3 {
		t.Fatalf("expected 3 curves (P-256, Ed25519, P-384), got %#v", stats.Curves)
	}
}

func TestLoadProviderEvidenceRejectsInvalidJSON(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{
			name: "duplicate status key",
			files: map[string]string{
				"status.json":       `{"oidc":{"status_code":200,"status_code":503}}`,
				"oidc-headers.json": `{}`,
			},
		},
		{
			name: "duplicate header",
			files: map[string]string{
				"status.json":       `{"oidc":{"status_code":200}}`,
				"oidc-headers.json": `{"X-Auth0-L":"[present]","X-Auth0-L":"[present]"}`,
			},
		},
		{
			name: "invalid UTF-8 header",
			files: map[string]string{
				"status.json":       `{"oidc":{"status_code":200}}`,
				"oidc-headers.json": "{\"X-Auth0-L\":\"\xff\"}",
			},
		},
		{
			name: "duplicate OIDC metadata key",
			files: map[string]string{
				"status.json": `{"oidc":{"status_code":200}}`,
				"oidc.json":   `{"issuer":"https://example.com","issuer":"https://other.example"}`,
			},
		},
		{
			name: "invalid UTF-8 OIDC metadata",
			files: map[string]string{
				"status.json": `{"oidc":{"status_code":200}}`,
				"oidc.json":   "{\"issuer\":\"\xff\"}",
			},
		},
		{
			name: "duplicate OAuth metadata key",
			files: map[string]string{
				"status.json":                     `{"oauth_authorization_server":{"status_code":200}}`,
				"oauth-authorization-server.json": `{"issuer":"https://example.com","issuer":"https://other.example"}`,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "data", "example")
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			for name, body := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			service := Service{
				Id:                          "example",
				OpenIDConfiguration:         "https://example.com/oidc",
				OAuthAuthorizationServerURI: "https://example.com/oauth",
			}
			if err := loadProviderEvidence(&service, root); err == nil {
				t.Fatal("expected invalid JSON to be rejected")
			}
		})
	}
}

func TestLoadKeyHistoryJSON(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data", "example", "keys")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"valid.json":        `{"kid":"good","kty":"RSA","first_observed":"2024-01-02T00:00:00Z","last_observed":null}`,
		"duplicate.json":    `{"kid":"bad","kid":"other","first_observed":"2024-01-02T00:00:00Z"}`,
		"invalid-utf8.json": "{\"kid\":\"\xff\",\"kty\":\"RSA\",\"first_observed\":\"2024-01-02T00:00:00Z\"}",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	active, inactive, err := loadKeyHistory("example", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].Kid != "good" || active[0].FirstObservedFormatted != "2024-01-02" || len(inactive) != 0 {
		t.Fatalf("unexpected key history: active=%#v inactive=%#v", active, inactive)
	}
}

func TestLoadProviderEvidenceMatchesStatusFieldExactly(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data", "example")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"status.json":       `{"oidc":{"STATUS_CODE":200}}`,
		"oidc-headers.json": `{"X-Auth0-L":"[present]"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	service := Service{Id: "example", OpenIDConfiguration: "https://example.com/oidc"}
	if err := loadProviderEvidence(&service, root); err != nil {
		t.Fatal(err)
	}
	if len(service.ProviderEvidence) != 0 {
		t.Fatalf("unexpected evidence from mismatched status field: %#v", service.ProviderEvidence)
	}
}

func TestLoadServiceKeyDataStrictStatusJSON(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
	}{
		{"mismatched field case", `{"jwks":{"STATUS_CODE":200}}`},
		{"duplicate status key", `{"jwks":{"status_code":200,"status_code":200}}`},
		{"invalid UTF-8", "{\"jwks\":{\"status_code\":200,\"note\":\"\xff\"}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "data", "example")
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(tc.status), 0644); err != nil {
				t.Fatal(err)
			}
			kd, err := loadServiceKeyData("example", root)
			if err != nil {
				t.Fatal(err)
			}
			if kd.jwksOK {
				t.Fatalf("expected jwksOK=false for %s", tc.name)
			}
		})
	}
}
