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
	if len(service.Providers) != 3 || service.Providers[0].ID != "ping" || service.Providers[1].ID != "okta" || service.Providers[2].ID != "salesforce" {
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
