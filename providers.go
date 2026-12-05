package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// FeaturedProviderThreshold is the minimum number of matched services required
	// for a detected provider to be highlighted on the home page and exposed in the
	// sidebar filter dropdown. Providers below this threshold are still detected on
	// individual service pages and automatically graduate once they reach it.
	FeaturedProviderThreshold = 5
)

// ProviderDefinition describes an identity provider or OIDC server implementation
// that the catalog can programmatically identify from crawl artifacts.
type ProviderDefinition struct {
	ID               string
	Name             string
	Category         string
	IconFile         string
	Website          string
	Summary          string
	DetectionSummary string
	EvidenceSource   string
	EvidenceLabel    string
	Caveat           string
}

// ProviderRow summarizes one detected provider for distribution tables, filters,
// and provider overview listings.
type ProviderRow struct {
	ProviderDefinition
	ServiceCount          int
	ServiceCountFormatted string
	ServicePercent        string
	ServiceBarPct         string
	Featured              bool
	ActiveServices        int
	ActiveKeyCount        int
	PrimaryAlgorithm      string
}

// ProviderStats aggregates catalog-wide provider identification metrics.
type ProviderStats struct {
	Available             bool
	Threshold             int
	TotalServices         int
	IdentifiedServices    int
	IdentifiedPercent     string
	OtherServices         int
	OtherPercent          string
	OtherBarPct           string
	FeaturedProviders     []ProviderRow
	LongTailProviders     []ProviderRow
	AllObservedProviders  []ProviderRow
	TrackedProviderCount  int
	FeaturedProviderCount int
	LongTailProviderCount int
}

// ProviderPageData holds everything needed to render a dedicated provider detail page.
type ProviderPageData struct {
	ProviderDefinition
	Featured               bool
	Threshold              int
	TotalCatalogServices   int
	ServiceCount           int
	ServiceCountFormatted  string
	ServicePercent         string
	OIDCDiscoveryCount     int
	OAuthMetadataCount     int
	ActiveServices         int
	ActiveKeyCount         int
	ActiveKeyFormatted     string
	AvgActiveKeys          string
	MedianKeyAgeDays       int
	HasKeyStats            bool
	PrimaryAlgorithm       string
	ECC256Services         int
	ECC256Percent          string
	Algorithms             []DistributionRow
	Services               []Service
}

var (
	oktaCustomAuthServerKeysPathRe = regexp.MustCompile(`/oauth2/[^/]+/v1/keys$`)
	oktaCustomAuthServerAuthPathRe = regexp.MustCompile(`/oauth2/[^/]+/v1/authorize$`)
)

// providerDefinitions is the single source of truth for all tracked identity
// providers, their official icons, documentation links, and descriptions.
var providerDefinitions = []ProviderDefinition{
	{
		ID:               "auth0",
		Name:             "Auth0",
		Category:         "Managed IdP",
		IconFile:         "auth0.svg",
		Website:          "https://auth0.com/",
		Summary:          "Managed authentication and authorization platform owned by Okta, commonly deployed behind custom login domains.",
		DetectionSummary: "Response headers X-Auth0-L or X-Auth0-RequestId, OIDC metadata mfa_challenge_endpoint (/mfa/challenge), or *.auth0.com host.",
		EvidenceSource:   "https://auth.auth0.com/.well-known/openid-configuration",
		EvidenceLabel:    "Auth0 discovery response",
	},
	{
		ID:               "okta",
		Name:             "Okta",
		Category:         "Managed IdP",
		IconFile:         "okta.svg",
		Website:          "https://www.okta.com/",
		Summary:          "Enterprise workforce and customer identity platform exposing standardized OAuth 2.0 / OIDC authorization servers.",
		DetectionSummary: "Response header X-Okta-Request-Id, JWKS path /oauth2/v1/keys (or /oauth2/{server}/v1/keys with matching /v1/authorize), or *.okta.com host (excluding Auth0-hosted tenants).",
		EvidenceSource:   "https://developer.okta.com/docs/reference/core-okta-api/#request-debugging",
		EvidenceLabel:    "Okta request debugging",
	},
	{
		ID:               "shopify",
		Name:             "Shopify",
		Category:         "Platform / Identity",
		IconFile:         "shopify.svg",
		Website:          "https://shopify.dev/docs/api/customer",
		Summary:          "Shopify Customer Account API OIDC issuers hosted per merchant shop under shopify.com/authentication/{shop-id}.",
		DetectionSummary: "Issuer or JWKS URI hosted on shopify.com/authentication/{shop-id}/... (with Shopify's protected_resources metadata).",
		EvidenceSource:   "https://shopify.dev/docs/api/customer#authentication",
		EvidenceLabel:    "Shopify Customer Account API",
	},
	{
		ID:               "duende",
		Name:             "Duende / IdentityServer",
		Category:         "Open-source / .NET OIDC",
		IconFile:         "duende.svg",
		Website:          "https://duendesoftware.com/products/identityserver",
		Summary:          "ASP.NET Core OpenID Connect and OAuth 2.0 framework (Duende IdentityServer and its predecessor IdentityServer4).",
		DetectionSummary: "JWKS URI path ending in /.well-known/openid-configuration/jwks (typically paired with /connect/authorize and /connect/token).",
		EvidenceSource:   "https://docs.duendesoftware.com/identityserver/reference/endpoints/discovery/",
		EvidenceLabel:    "Duende discovery endpoint",
	},
	{
		ID:               "ping",
		Name:             "Ping Identity / ForgeRock",
		Category:         "Enterprise IdP",
		IconFile:         "ping.svg",
		Website:          "https://www.pingidentity.com/",
		Summary:          "Enterprise identity suite encompassing PingFederate and ForgeRock Access Management (AM) / PingOne AIC.",
		DetectionSummary: "ForgeRock header X-ForgeRock-TransactionId or /am/oauth2/ endpoints; PingFederate metadata ping_end_session_endpoint / ping_revoked_sris_endpoint or /pf/JWKS and /as/authorization.oauth2 paths.",
		EvidenceSource:   "https://docs.pingidentity.com/pingoneaic/tenants/audit-debug-logs-pull.html",
		EvidenceLabel:    "Ping Identity documentation",
	},
	{
		ID:               "ory",
		Name:             "Ory Hydra",
		Category:         "Open-source OIDC",
		IconFile:         "ory.svg",
		Website:          "https://www.ory.sh/hydra/",
		Summary:          "Open-source, cloud-native OAuth 2.0 and OpenID Connect server written in Go.",
		DetectionSummary: "OIDC metadata credentials_endpoint_draft_00, or /oauth2/auth paired with /oauth2/sessions/logout.",
		EvidenceSource:   "https://www.ory.sh/docs/hydra",
		EvidenceLabel:    "Ory Hydra documentation",
	},
	{
		ID:               "openiddict",
		Name:             "OpenIddict",
		Category:         "Open-source / .NET OIDC",
		IconFile:         "openiddict.svg",
		Website:          "https://openiddict.com/",
		Summary:          "Open-source OAuth 2.0 and OpenID Connect stack for .NET, also embedded as the identity layer in Umbraco and Optimizely.",
		DetectionSummary: "JWKS path /.well-known/jwks paired with /connect/authorize, /umbraco/delivery/api/v1/security/member/authorize, or /api/episerver/connect/authorize.",
		EvidenceSource:   "https://documentation.openiddict.com/",
		EvidenceLabel:    "OpenIddict documentation",
	},
	{
		ID:               "doorkeeper",
		Name:             "Doorkeeper",
		Category:         "Open-source / Ruby OIDC",
		IconFile:         "doorkeeper.png",
		Website:          "https://doorkeeper.gitbook.io/guides/",
		Summary:          "OAuth 2.0 and OpenID Connect provider gem for Ruby on Rails applications (doorkeeper-openid_connect).",
		DetectionSummary: "JWKS path /oauth/discovery/keys paired with /oauth/authorize.",
		EvidenceSource:   "https://github.com/doorkeeper-gem/doorkeeper-openid_connect",
		EvidenceLabel:    "doorkeeper-openid_connect",
	},
	{
		ID:               "salesforce",
		Name:             "Salesforce",
		Category:         "Enterprise / Cloud Platform",
		IconFile:         "salesforce.svg",
		Website:          "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oidc_endpoints.htm",
		Summary:          "Salesforce Identity and Experience Cloud OIDC endpoints serving customer portals and enterprise orgs.",
		DetectionSummary: "Response headers X-Sfdc-Edge-Cache or X-Sfdc-Request-Id, or /services/oauth2/authorize paired with /id/keys.",
		EvidenceSource:   "https://github.com/UnitVectorY-Labs/jwks-observer/pull/114",
		EvidenceLabel:    "Observer header notes",
		Caveat:           "Salesforce headers identify its edge infrastructure, which also serves non-identity products; endpoint paths confirm Salesforce OAuth/OIDC.",
	},
	{
		ID:               "shibboleth",
		Name:             "Shibboleth",
		Category:         "Open-source / Higher-Ed IdP",
		IconFile:         "shibboleth.png",
		Website:          "https://www.shibboleth.net/",
		Summary:          "Open-source federated identity provider widely deployed across universities, research labs, and academic federations.",
		DetectionSummary: "Shibboleth OIDC plugin paths /idp/profile/oidc/keyset and /idp/profile/oidc/authorize.",
		EvidenceSource:   "https://shibboleth.atlassian.net/wiki/spaces/IDPPLUGINS/pages/1376878976/OIDC+OP",
		EvidenceLabel:    "Shibboleth OIDC OP plugin",
	},
	{
		ID:               "cloudflare",
		Name:             "Cloudflare Access",
		Category:         "Zero-Trust Access",
		IconFile:         "cloudflare.svg",
		Website:          "https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/",
		Summary:          "Cloudflare Zero Trust Access team endpoints publishing JWT verification keys for protected applications.",
		DetectionSummary: "JWKS URI path /cdn-cgi/access/certs or host *.cloudflareaccess.com.",
		EvidenceSource:   "https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/",
		EvidenceLabel:    "Cloudflare Access JWT docs",
	},
	{
		ID:               "workos",
		Name:             "WorkOS AuthKit",
		Category:         "Managed IdP",
		IconFile:         "workos.svg",
		Website:          "https://workos.com/docs/authkit",
		Summary:          "Developer-focused enterprise authentication and SSO platform powering AuthKit custom login domains.",
		DetectionSummary: "AuthKit endpoint tuple (/oauth2/jwks, /oauth2/authorize, /oauth2/token) with WorkOS AuthKit frame-ancestors CSP signature.",
		EvidenceSource:   "https://workos.com/docs/authkit",
		EvidenceLabel:    "WorkOS AuthKit docs",
	},
	{
		ID:               "spring",
		Name:             "Spring Authorization Server",
		Category:         "Open-source / Java OIDC",
		IconFile:         "spring.svg",
		Website:          "https://spring.io/projects/spring-authorization-server",
		Summary:          "Official Spring framework implementation of the OAuth 2.1 and OpenID Connect 1.0 specifications.",
		DetectionSummary: "Default Spring Authorization Server path combination: /oauth2/jwks, /oauth2/authorize, /oauth2/token, and /connect/logout.",
		EvidenceSource:   "https://docs.spring.io/spring-authorization-server/reference/protocol-endpoints.html",
		EvidenceLabel:    "Spring protocol endpoints",
	},
	{
		ID:               "node-oidc-provider",
		Name:             "node-oidc-provider",
		Category:         "Open-source / Node.js OIDC",
		IconFile:         "node-oidc-provider.svg",
		Website:          "https://github.com/panva/node-oidc-provider",
		Summary:          "Certified OpenID Connect provider implementation for Node.js maintained by Filip Skokan.",
		DetectionSummary: "Default node-oidc-provider endpoint tuple: /jwks, /auth, /token, and /session/end (or /oidc/* prefix).",
		EvidenceSource:   "https://github.com/panva/node-oidc-provider/blob/main/docs/README.md",
		EvidenceLabel:    "node-oidc-provider docs",
	},
	// --- Long-tail tracked providers (< 5 services today; auto-graduate at threshold) ---
	{
		ID:               "akamai",
		Name:             "Akamai Identity Cloud",
		Category:         "Managed IdP",
		IconFile:         "akamai.svg",
		Website:          "https://techdocs.akamai.com/identity-cloud/docs",
		Summary:          "Enterprise customer identity and access management platform (formerly Janrain).",
		DetectionSummary: "Proprietary OIDC discovery fields agent_smith_url and certs_uri.",
		EvidenceSource:   "https://techdocs.akamai.com/identity-cloud/docs",
		EvidenceLabel:    "Akamai Identity Cloud docs",
	},
	{
		ID:               "better-auth",
		Name:             "Better Auth",
		Category:         "Open-source / TypeScript",
		IconFile:         "better-auth.svg",
		Website:          "https://www.better-auth.com/",
		Summary:          "TypeScript authentication framework with built-in OIDC / OAuth 2.1 provider plugins.",
		DetectionSummary: "Default Better Auth endpoint tuple: /api/auth/jwks, /api/auth/oauth2/authorize, and /api/auth/oauth2/token.",
		EvidenceSource:   "https://www.better-auth.com/docs/plugins/oidc-provider",
		EvidenceLabel:    "Better Auth OIDC plugin",
	},
	{
		ID:               "frontegg",
		Name:             "Frontegg",
		Category:         "Managed IdP",
		IconFile:         "frontegg.svg",
		Website:          "https://frontegg.com/",
		Summary:          "Multi-tenant B2B user management and authentication platform.",
		DetectionSummary: "Userinfo endpoint /identity/resources/users/v2/me paired with /oauth/authorize.",
		EvidenceSource:   "https://developers.frontegg.com/",
		EvidenceLabel:    "Frontegg documentation",
	},
	{
		ID:               "casdoor",
		Name:             "Casdoor",
		Category:         "Open-source OIDC",
		IconFile:         "casdoor.svg",
		Website:          "https://casdoor.org/",
		Summary:          "Open-source UI-first Identity and Access Management (IAM) / SSO platform built by the Casbin community.",
		DetectionSummary: "Casdoor OIDC endpoint tuple: /.well-known/jwks, /login/oauth/authorize, /api/login/oauth/access_token, and /api/userinfo.",
		EvidenceSource:   "https://casdoor.org/docs/how-to-connect/oidc/overview",
		EvidenceLabel:    "Casdoor OIDC docs",
	},
	{
		ID:               "fusionauth",
		Name:             "FusionAuth",
		Category:         "Self-hosted / Cloud IdP",
		IconFile:         "fusionauth.svg",
		Website:          "https://fusionauth.io/",
		Summary:          "Developer-focused authentication and authorization platform deployable self-hosted or in FusionAuth Cloud.",
		DetectionSummary: "FusionAuth OIDC signature (/.well-known/jwks.json, /oauth2/authorize, /oauth2/token, /oauth2/userinfo, /oauth2/logout with device_authorization_endpoint and backchannel_logout_supported).",
		EvidenceSource:   "https://fusionauth.io/docs/lifecycle/authenticate-users/oauth/endpoints",
		EvidenceLabel:    "FusionAuth OAuth endpoints",
	},
	{
		ID:               "keycloak",
		Name:             "Keycloak",
		Category:         "Open-source OIDC",
		IconFile:         "keycloak.svg",
		Website:          "https://www.keycloak.org/",
		Summary:          "CNCF open-source identity and access management server for modern applications and services.",
		DetectionSummary: "Realm endpoint paths /protocol/openid-connect/certs or /protocol/openid-connect/auth.",
		EvidenceSource:   "https://www.keycloak.org/docs/latest/securing_apps/#_oidc",
		EvidenceLabel:    "Keycloak OIDC docs",
	},
	{
		ID:               "reachfive",
		Name:             "ReachFive",
		Category:         "Managed IdP",
		IconFile:         "reachfive.png",
		Website:          "https://developer.reachfive.com/",
		Summary:          "Customer Identity and Access Management (CIAM) platform focused on consumer brands.",
		DetectionSummary: "OIDC service_documentation pointing to developer.reachfive.com or /identity/v1/userinfo paired with /identity/v1/logout.",
		EvidenceSource:   "https://developer.reachfive.com/",
		EvidenceLabel:    "ReachFive developer portal",
	},
	{
		ID:               "zitadel",
		Name:             "Zitadel",
		Category:         "Open-source / Cloud IdP",
		IconFile:         "zitadel.svg",
		Website:          "https://zitadel.com/",
		Summary:          "Open-source turnkey identity infrastructure built in Go with native multi-tenancy.",
		DetectionSummary: "Zitadel OIDC endpoint tuple: /oauth/v2/keys, /oauth/v2/authorize, /oauth/v2/token, and /oidc/v1/userinfo.",
		EvidenceSource:   "https://zitadel.com/docs/apis/openidoauth/endpoints",
		EvidenceLabel:    "Zitadel OIDC endpoints",
	},
	{
		ID:               "entra",
		Name:             "Microsoft Entra ID",
		Category:         "Managed IdP",
		IconFile:         "entra.svg",
		Website:          "https://learn.microsoft.com/en-us/entra/identity/",
		Summary:          "Microsoft's cloud identity and access management service (formerly Azure Active Directory).",
		DetectionSummary: "Response header X-Ms-Ests-Server, or host *.microsoftonline.com / *.b2clogin.com.",
		EvidenceSource:   "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
		EvidenceLabel:    "Microsoft discovery response",
	},
}

var providerDefByID = func() map[string]ProviderDefinition {
	m := make(map[string]ProviderDefinition, len(providerDefinitions))
	for _, def := range providerDefinitions {
		m[def.ID] = def
	}
	return m
}()

func urlPath(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Path
}

func urlHost(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func hostMatchesDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func jsonStringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func jsonHasField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	_, ok := m[key]
	return ok
}

// loadProviderEvidence inspects successful observer response headers, OIDC/OAuth
// discovery metadata, and catalog endpoint URLs to identify provider signals.
// Failed fetches may leave stale files behind, so status.json is authoritative
// for response headers and discovery documents.
func loadProviderEvidence(service *Service, observerPath string) error {
	base := filepath.Join(observerPath, "data", service.Id)
	statuses := make(map[string]struct {
		StatusCode int `json:"status_code"`
	})
	statusData, err := os.ReadFile(filepath.Join(base, "status.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(statusData) > 0 {
		if err := json.Unmarshal(statusData, &statuses); err != nil {
			return err
		}
	}

	endpoints := []struct{ key, headerFile, metaFile, label, url string }{
		{"oidc", "oidc-headers.json", "oidc.json", "OpenID configuration", service.OpenIDConfiguration},
		{"oauth_authorization_server", "oauth-authorization-server-headers.json", "oauth-authorization-server.json", "OAuth 2.0 authorization server metadata", service.OAuthAuthorizationServerURI},
		{"jwks", "jwks-headers.json", "", "JWKS", service.JWKSURI},
	}

	providerHeaders := map[string]string{
		"x-auth0-l":                 "auth0",
		"x-auth0-requestid":         "auth0",
		"x-okta-request-id":         "okta",
		"x-sfdc-edge-cache":         "salesforce",
		"x-sfdc-request-id":         "salesforce",
		"x-forgerock-transactionid": "ping",
		"x-ms-ests-server":          "entra",
	}

	providers := make(map[string]DetectedProvider)
	seenEvidence := make(map[string]bool)
	addEvidence := func(providerID, kind, signal, endpointLabel, endpointURL string) {
		def, ok := providerDefByID[providerID]
		if !ok {
			return
		}
		providers[def.ID] = DetectedProvider{
			ID:       def.ID,
			Name:     def.Name,
			IconFile: def.IconFile,
		}
		dedupeKey := def.ID + "|" + kind + "|" + signal + "|" + endpointLabel
		if seenEvidence[dedupeKey] {
			return
		}
		seenEvidence[dedupeKey] = true
		service.ProviderEvidence = append(service.ProviderEvidence, ProviderEvidence{
			ProviderID:   def.ID,
			ProviderName: def.Name,
			SignalKind:   kind,
			Header:       signal,
			Endpoint:     endpointLabel,
			URL:          endpointURL,
		})
	}

	// Track CSP headers from successful responses for signals that rely on CSP.
	var cspByEndpoint []struct{ label, url, csp string }

	// Load response headers and discovery JSON from successful (HTTP 200) crawls.
	type metaDoc struct {
		label string
		url   string
		data  map[string]any
	}
	var docs []metaDoc

	for _, endpoint := range endpoints {
		if endpoint.url == "" || statuses[endpoint.key].StatusCode != 200 {
			continue
		}
		content, err := os.ReadFile(filepath.Join(base, endpoint.headerFile))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if len(content) > 0 {
			var headers map[string]string
			if err := json.Unmarshal(content, &headers); err != nil {
				return fmt.Errorf("%s: %w", endpoint.headerFile, err)
			}
			for header, value := range headers {
				lower := strings.ToLower(header)
				if lower == "content-security-policy" && value != "" {
					cspByEndpoint = append(cspByEndpoint, struct{ label, url, csp string }{endpoint.label, endpoint.url, value})
				}
				providerID, ok := providerHeaders[lower]
				if !ok || value != "[present]" {
					continue
				}
				addEvidence(providerID, "Response header", header, endpoint.label, endpoint.url)
			}
		}

		if endpoint.metaFile != "" {
			metaContent, err := os.ReadFile(filepath.Join(base, endpoint.metaFile))
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if len(metaContent) > 0 {
				var parsed map[string]any
				if err := json.Unmarshal(metaContent, &parsed); err != nil {
					return fmt.Errorf("%s: %w", endpoint.metaFile, err)
				}
				docs = append(docs, metaDoc{label: endpoint.label, url: endpoint.url, data: parsed})
			}
		}
	}

	// Inspect catalog endpoint URLs (always available in services.yaml).
	jwksPath := urlPath(service.JWKSURI)
	jwksHost := urlHost(service.JWKSURI)
	oidcHost := urlHost(service.OpenIDConfiguration)
	oidcPath := urlPath(service.OpenIDConfiguration)

	// Pick primary discovery document (prefer OIDC, fall back to OAuth 2.0 metadata).
	var primaryMeta map[string]any
	primaryLabel := "OpenID configuration"
	primaryURL := service.OpenIDConfiguration
	if len(docs) > 0 {
		primaryMeta = docs[0].data
		primaryLabel = docs[0].label
		primaryURL = docs[0].url
	}

	issuer := jsonStringField(primaryMeta, "issuer")
	issuerHost := urlHost(issuer)
	authEP := jsonStringField(primaryMeta, "authorization_endpoint")
	tokenEP := jsonStringField(primaryMeta, "token_endpoint")
	userinfoEP := jsonStringField(primaryMeta, "userinfo_endpoint")
	endSessionEP := jsonStringField(primaryMeta, "end_session_endpoint")
	serviceDoc := jsonStringField(primaryMeta, "service_documentation")

	authPath := urlPath(authEP)
	tokenPath := urlPath(tokenEP)
	userinfoPath := urlPath(userinfoEP)
	endSessionPath := urlPath(endSessionEP)

	// --- Auth0 (discovery & host signals) ---
	for _, doc := range docs {
		if mfa := jsonStringField(doc.data, "mfa_challenge_endpoint"); strings.HasSuffix(urlPath(mfa), "/mfa/challenge") {
			addEvidence("auth0", "OIDC metadata", "mfa_challenge_endpoint", doc.label, doc.url)
		}
	}
	if hostMatchesDomain(jwksHost, "auth0.com") {
		addEvidence("auth0", "Endpoint URL", "*.auth0.com", "JWKS", service.JWKSURI)
	}
	if hostMatchesDomain(oidcHost, "auth0.com") {
		addEvidence("auth0", "Endpoint URL", "*.auth0.com", "OpenID configuration", service.OpenIDConfiguration)
	}

	// --- Okta (path & host signals; avoid misclassifying Auth0-hosted tenants like id.okta.com) ---
	if strings.HasSuffix(jwksPath, "/oauth2/v1/keys") {
		addEvidence("okta", "Endpoint URL", "/oauth2/v1/keys", "JWKS", service.JWKSURI)
	} else if oktaCustomAuthServerKeysPathRe.MatchString(jwksPath) && oktaCustomAuthServerAuthPathRe.MatchString(authPath) {
		addEvidence("okta", "Endpoint URL", "/oauth2/{server}/v1/keys", "JWKS", service.JWKSURI)
	}
	if _, isAuth0 := providers["auth0"]; !isAuth0 {
		if hostMatchesDomain(jwksHost, "okta.com") {
			addEvidence("okta", "Endpoint URL", "*.okta.com", "JWKS", service.JWKSURI)
		}
		if hostMatchesDomain(oidcHost, "okta.com") {
			addEvidence("okta", "Endpoint URL", "*.okta.com", "OpenID configuration", service.OpenIDConfiguration)
		}
	}

	// --- Shopify (Customer Account API merchant issuers) ---
	if (jwksHost == "shopify.com" || issuerHost == "shopify.com") && strings.Contains(service.JWKSURI, "/authentication/") {
		addEvidence("shopify", "Endpoint URL", "shopify.com/authentication/*", "JWKS", service.JWKSURI)
		for _, doc := range docs {
			if jsonHasField(doc.data, "protected_resources") {
				addEvidence("shopify", "OIDC metadata", "protected_resources", doc.label, doc.url)
			}
		}
	}

	// --- Duende / IdentityServer (.NET) ---
	if strings.HasSuffix(jwksPath, "/.well-known/openid-configuration/jwks") {
		addEvidence("duende", "Endpoint URL", "/.well-known/openid-configuration/jwks", "JWKS", service.JWKSURI)
	}

	// --- Ping Identity / ForgeRock (PingFederate + ForgeRock AM path/metadata signals) ---
	if strings.Contains(jwksPath, "/am/oauth2/") {
		addEvidence("ping", "Endpoint URL", "/am/oauth2/*", "JWKS", service.JWKSURI)
	} else if strings.Contains(oidcPath, "/am/oauth2/") {
		addEvidence("ping", "Endpoint URL", "/am/oauth2/*", "OpenID configuration", service.OpenIDConfiguration)
	}
	if strings.HasSuffix(jwksPath, "/pf/JWKS") {
		addEvidence("ping", "Endpoint URL", "/pf/JWKS", "JWKS", service.JWKSURI)
	}
	for _, doc := range docs {
		if jsonHasField(doc.data, "ping_end_session_endpoint") {
			addEvidence("ping", "OIDC metadata", "ping_end_session_endpoint", doc.label, doc.url)
		}
		if jsonHasField(doc.data, "ping_revoked_sris_endpoint") {
			addEvidence("ping", "OIDC metadata", "ping_revoked_sris_endpoint", doc.label, doc.url)
		}
		if strings.HasSuffix(urlPath(jsonStringField(doc.data, "authorization_endpoint")), "/as/authorization.oauth2") {
			addEvidence("ping", "OIDC metadata", "/as/authorization.oauth2", doc.label, doc.url)
		}
	}

	// --- Ory Hydra ---
	for _, doc := range docs {
		if jsonHasField(doc.data, "credentials_endpoint_draft_00") {
			addEvidence("ory", "OIDC metadata", "credentials_endpoint_draft_00", doc.label, doc.url)
		}
		docAuth := urlPath(jsonStringField(doc.data, "authorization_endpoint"))
		docEnd := urlPath(jsonStringField(doc.data, "end_session_endpoint"))
		if strings.HasSuffix(docAuth, "/oauth2/auth") && strings.HasSuffix(docEnd, "/oauth2/sessions/logout") {
			addEvidence("ory", "OIDC metadata", "/oauth2/sessions/logout", doc.label, doc.url)
		}
	}

	// --- OpenIddict (standalone .NET + Umbraco + Optimizely/Episerver) ---
	if strings.HasSuffix(jwksPath, "/.well-known/jwks") {
		for _, doc := range docs {
			docAuth := urlPath(jsonStringField(doc.data, "authorization_endpoint"))
			switch {
			case strings.Contains(docAuth, "/umbraco/delivery/api/v1/security/member/authorize"):
				addEvidence("openiddict", "OIDC metadata", "/umbraco/.../member/authorize + /.well-known/jwks", doc.label, doc.url)
			case strings.Contains(docAuth, "/api/episerver/connect/authorize"):
				addEvidence("openiddict", "OIDC metadata", "/api/episerver/connect/authorize + /.well-known/jwks", doc.label, doc.url)
			case strings.HasSuffix(docAuth, "/connect/authorize"):
				addEvidence("openiddict", "OIDC metadata", "/connect/authorize + /.well-known/jwks", doc.label, doc.url)
			}
		}
	}

	// --- Doorkeeper (Ruby on Rails) ---
	if strings.HasSuffix(jwksPath, "/oauth/discovery/keys") && (authPath == "" || strings.HasSuffix(authPath, "/oauth/authorize")) {
		addEvidence("doorkeeper", "Endpoint URL", "/oauth/discovery/keys", "JWKS", service.JWKSURI)
	}

	// --- Salesforce (OIDC path fallback when Cloudflare/CDN strips X-Sfdc-* headers) ---
	if strings.HasSuffix(jwksPath, "/id/keys") && strings.HasSuffix(authPath, "/services/oauth2/authorize") {
		addEvidence("salesforce", "OIDC metadata", "/services/oauth2/authorize + /id/keys", primaryLabel, primaryURL)
	}

	// --- Shibboleth IdP ---
	if strings.Contains(jwksPath, "/idp/profile/oidc/keyset") {
		addEvidence("shibboleth", "Endpoint URL", "/idp/profile/oidc/keyset", "JWKS", service.JWKSURI)
	}
	for _, doc := range docs {
		if strings.Contains(urlPath(jsonStringField(doc.data, "authorization_endpoint")), "/idp/profile/oidc/authorize") {
			addEvidence("shibboleth", "OIDC metadata", "/idp/profile/oidc/authorize", doc.label, doc.url)
		}
	}

	// --- Cloudflare Access ---
	if jwksPath == "/cdn-cgi/access/certs" {
		addEvidence("cloudflare", "Endpoint URL", "/cdn-cgi/access/certs", "JWKS", service.JWKSURI)
	} else if hostMatchesDomain(jwksHost, "cloudflareaccess.com") {
		addEvidence("cloudflare", "Endpoint URL", "*.cloudflareaccess.com", "JWKS", service.JWKSURI)
	}

	// --- WorkOS AuthKit ---
	if jwksPath == "/oauth2/jwks" && authPath == "/oauth2/authorize" && tokenPath == "/oauth2/token" {
		for _, item := range cspByEndpoint {
			if strings.Contains(item.csp, "https://bolt.new https://lovable.dev https://replit.com") {
				addEvidence("workos", "Response CSP", "WorkOS AuthKit frame-ancestors + /oauth2/jwks", item.label, item.url)
			}
		}
	}

	// --- Spring Authorization Server ---
	if strings.HasSuffix(jwksPath, "/oauth2/jwks") &&
		strings.HasSuffix(authPath, "/oauth2/authorize") &&
		strings.HasSuffix(tokenPath, "/oauth2/token") &&
		strings.HasSuffix(endSessionPath, "/connect/logout") {
		addEvidence("spring", "OIDC metadata", "/oauth2/jwks + /connect/logout", primaryLabel, primaryURL)
	}

	// --- node-oidc-provider ---
	if (jwksPath == "/jwks" || jwksPath == "/oidc/jwks") &&
		(authPath == "/auth" || authPath == "/oidc/auth") &&
		(tokenPath == "/token" || tokenPath == "/oidc/token") &&
		(endSessionPath == "/session/end" || endSessionPath == "/oidc/session/end") {
		addEvidence("node-oidc-provider", "OIDC metadata", "/jwks + /auth + /session/end", primaryLabel, primaryURL)
	}

	// --- Long-tail tracked providers ---

	// Akamai Identity Cloud
	for _, doc := range docs {
		if jsonHasField(doc.data, "agent_smith_url") && jsonHasField(doc.data, "certs_uri") {
			addEvidence("akamai", "OIDC metadata", "agent_smith_url + certs_uri", doc.label, doc.url)
		}
	}

	// Better Auth
	if strings.HasSuffix(jwksPath, "/api/auth/jwks") &&
		strings.HasSuffix(authPath, "/api/auth/oauth2/authorize") &&
		strings.HasSuffix(tokenPath, "/api/auth/oauth2/token") {
		addEvidence("better-auth", "OIDC metadata", "/api/auth/jwks + /api/auth/oauth2/*", primaryLabel, primaryURL)
	}

	// Frontegg
	if strings.HasSuffix(userinfoPath, "/identity/resources/users/v2/me") && strings.HasSuffix(authPath, "/oauth/authorize") {
		addEvidence("frontegg", "OIDC metadata", "/identity/resources/users/v2/me", primaryLabel, primaryURL)
	}

	// Casdoor
	if jwksPath == "/.well-known/jwks" &&
		authPath == "/login/oauth/authorize" &&
		tokenPath == "/api/login/oauth/access_token" &&
		userinfoPath == "/api/userinfo" {
		addEvidence("casdoor", "OIDC metadata", "/login/oauth/authorize + /api/login/oauth/access_token", primaryLabel, primaryURL)
	}

	// FusionAuth
	if jwksPath == "/.well-known/jwks.json" &&
		authPath == "/oauth2/authorize" &&
		tokenPath == "/oauth2/token" &&
		userinfoPath == "/oauth2/userinfo" &&
		endSessionPath == "/oauth2/logout" &&
		jsonHasField(primaryMeta, "device_authorization_endpoint") &&
		jsonHasField(primaryMeta, "backchannel_logout_supported") {
		addEvidence("fusionauth", "OIDC metadata", "FusionAuth /oauth2/* discovery profile", primaryLabel, primaryURL)
	}

	// Keycloak
	if strings.Contains(jwksPath, "/protocol/openid-connect/certs") {
		addEvidence("keycloak", "Endpoint URL", "/protocol/openid-connect/certs", "JWKS", service.JWKSURI)
	} else if strings.Contains(authPath, "/protocol/openid-connect/auth") {
		addEvidence("keycloak", "OIDC metadata", "/protocol/openid-connect/auth", primaryLabel, primaryURL)
	}

	// ReachFive
	if strings.Contains(strings.ToLower(serviceDoc), "developer.reachfive.com") {
		addEvidence("reachfive", "OIDC metadata", "service_documentation (developer.reachfive.com)", primaryLabel, primaryURL)
	} else if strings.HasSuffix(userinfoPath, "/identity/v1/userinfo") && strings.HasSuffix(endSessionPath, "/identity/v1/logout") {
		addEvidence("reachfive", "OIDC metadata", "/identity/v1/userinfo + /identity/v1/logout", primaryLabel, primaryURL)
	}

	// Zitadel
	if jwksPath == "/oauth/v2/keys" &&
		authPath == "/oauth/v2/authorize" &&
		tokenPath == "/oauth/v2/token" &&
		userinfoPath == "/oidc/v1/userinfo" {
		addEvidence("zitadel", "OIDC metadata", "/oauth/v2/keys + /oidc/v1/userinfo", primaryLabel, primaryURL)
	}

	// Microsoft Entra ID (host fallback in addition to X-Ms-Ests-Server header)
	if hostMatchesDomain(jwksHost, "microsoftonline.com") || hostMatchesDomain(jwksHost, "b2clogin.com") {
		addEvidence("entra", "Endpoint URL", jwksHost, "JWKS", service.JWKSURI)
	} else if hostMatchesDomain(oidcHost, "microsoftonline.com") || hostMatchesDomain(oidcHost, "b2clogin.com") {
		addEvidence("entra", "Endpoint URL", oidcHost, "OpenID configuration", service.OpenIDConfiguration)
	}

	sort.Slice(service.ProviderEvidence, func(i, j int) bool {
		a, b := service.ProviderEvidence[i], service.ProviderEvidence[j]
		if a.ProviderName != b.ProviderName {
			return a.ProviderName < b.ProviderName
		}
		if a.SignalKind != b.SignalKind {
			return a.SignalKind < b.SignalKind
		}
		if a.Header != b.Header {
			return a.Header < b.Header
		}
		return a.Endpoint < b.Endpoint
	})
	for _, provider := range providers {
		service.Providers = append(service.Providers, provider)
	}
	sort.Slice(service.Providers, func(i, j int) bool { return service.Providers[i].Name < service.Providers[j].Name })
	return nil
}

// computeProviderStats computes catalog-wide provider distributions and builds
// dedicated page data for each observed provider.
func computeProviderStats(services []Service, keyData map[string]serviceKeyData, available bool) (ProviderStats, map[string]ProviderPageData) {
	stats := ProviderStats{
		Available:            available,
		Threshold:            FeaturedProviderThreshold,
		TotalServices:        len(services),
		TrackedProviderCount: len(providerDefinitions),
	}
	pages := make(map[string]ProviderPageData)
	if !available || len(services) == 0 {
		return stats, pages
	}

	servicesByProvider := make(map[string][]Service)
	for _, svc := range services {
		if len(svc.Providers) > 0 {
			stats.IdentifiedServices++
		}
		for _, p := range svc.Providers {
			servicesByProvider[p.ID] = append(servicesByProvider[p.ID], svc)
		}
	}

	stats.OtherServices = stats.TotalServices - stats.IdentifiedServices
	stats.IdentifiedPercent = formatPercent(stats.IdentifiedServices, stats.TotalServices)
	stats.OtherPercent = formatPercent(stats.OtherServices, stats.TotalServices)
	stats.OtherBarPct = formatBarPct(stats.OtherServices, stats.TotalServices)

	for _, def := range providerDefinitions {
		matched := servicesByProvider[def.ID]
		if len(matched) == 0 {
			continue
		}

		// Sort matched services alphabetically by Name
		sort.Slice(matched, func(i, j int) bool {
			return strings.ToLower(matched[i].Name) < strings.ToLower(matched[j].Name)
		})

		featured := len(matched) >= FeaturedProviderThreshold

		var oidcCount, oauthCount, activeServices, activeKeys, ecc256Services int
		var keyAges []int
		algServiceSets := make(map[string]map[string]bool)
		algKeyCounts := make(map[string]int)

		for _, svc := range matched {
			if svc.OpenIDConfiguration != "" {
				oidcCount++
			}
			if svc.OAuthAuthorizationServerURI != "" {
				oauthCount++
			}
			kd, ok := keyData[svc.Id]
			if !ok || !kd.jwksOK || len(kd.activeKeys) == 0 {
				continue
			}
			activeServices++
			hasECC256 := false
			for _, k := range kd.activeKeys {
				activeKeys++
				keyAges = append(keyAges, k.DaysActive)
				if isECC256Key(k.Kty, k.Crv, k.Alg) {
					hasECC256 = true
				}
				label := describeKeyAlgorithm(k)
				algKeyCounts[label]++
				if algServiceSets[label] == nil {
					algServiceSets[label] = make(map[string]bool)
				}
				algServiceSets[label][svc.Id] = true
			}
			if hasECC256 {
				ecc256Services++
			}
		}

		// Build compact algorithm breakdown for this provider
		var algLabels []string
		for label := range algServiceSets {
			algLabels = append(algLabels, label)
		}
		sort.Slice(algLabels, func(i, j int) bool {
			a, b := algLabels[i], algLabels[j]
			if len(algServiceSets[a]) != len(algServiceSets[b]) {
				return len(algServiceSets[a]) > len(algServiceSets[b])
			}
			if algKeyCounts[a] != algKeyCounts[b] {
				return algKeyCounts[a] > algKeyCounts[b]
			}
			return a < b
		})

		var algRows []DistributionRow
		primaryAlg := "—"
		for idx, label := range algLabels {
			sc := len(algServiceSets[label])
			kc := algKeyCounts[label]
			if idx == 0 && activeServices > 0 {
				primaryAlg = fmt.Sprintf("%s (%s)", label, formatPercent(sc, activeServices))
			}
			algRows = append(algRows, DistributionRow{
				Label:                 label,
				Code:                  label,
				ServiceCount:          sc,
				ServiceCountFormatted: formatInt(sc),
				ServicePercent:        formatPercent(sc, activeServices),
				ServiceBarPct:         formatBarPct(sc, activeServices),
				KeyCount:              kc,
				KeyCountFormatted:     formatInt(kc),
				KeyPercent:            formatPercent(kc, activeKeys),
			})
		}

		medianAge := 0
		if len(keyAges) > 0 {
			sort.Ints(keyAges)
			medianAge = keyAges[len(keyAges)/2]
		}
		avgKeys := "—"
		if activeServices > 0 {
			avgKeys = fmt.Sprintf("%.1f", float64(activeKeys)/float64(activeServices))
		}

		row := ProviderRow{
			ProviderDefinition:    def,
			ServiceCount:          len(matched),
			ServiceCountFormatted: formatInt(len(matched)),
			ServicePercent:        formatPercent(len(matched), stats.TotalServices),
			ServiceBarPct:         formatBarPct(len(matched), stats.TotalServices),
			Featured:              featured,
			ActiveServices:        activeServices,
			ActiveKeyCount:        activeKeys,
			PrimaryAlgorithm:      primaryAlg,
		}
		stats.AllObservedProviders = append(stats.AllObservedProviders, row)
		if featured {
			stats.FeaturedProviders = append(stats.FeaturedProviders, row)
		} else {
			stats.LongTailProviders = append(stats.LongTailProviders, row)
		}

		pages[def.ID] = ProviderPageData{
			ProviderDefinition:    def,
			Featured:              featured,
			Threshold:             FeaturedProviderThreshold,
			TotalCatalogServices:  stats.TotalServices,
			ServiceCount:          len(matched),
			ServiceCountFormatted: formatInt(len(matched)),
			ServicePercent:        formatPercent(len(matched), stats.TotalServices),
			OIDCDiscoveryCount:    oidcCount,
			OAuthMetadataCount:    oauthCount,
			ActiveServices:        activeServices,
			ActiveKeyCount:        activeKeys,
			ActiveKeyFormatted:    formatInt(activeKeys),
			AvgActiveKeys:         avgKeys,
			MedianKeyAgeDays:      medianAge,
			HasKeyStats:           activeServices > 0,
			PrimaryAlgorithm:      primaryAlg,
			ECC256Services:        ecc256Services,
			ECC256Percent:         formatPercent(ecc256Services, activeServices),
			Algorithms:            algRows,
			Services:              matched,
		}
	}

	sortRows := func(rows []ProviderRow) {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].ServiceCount != rows[j].ServiceCount {
				return rows[i].ServiceCount > rows[j].ServiceCount
			}
			return rows[i].Name < rows[j].Name
		})
	}
	sortRows(stats.AllObservedProviders)
	sortRows(stats.FeaturedProviders)
	sortRows(stats.LongTailProviders)

	stats.FeaturedProviderCount = len(stats.FeaturedProviders)
	stats.LongTailProviderCount = len(stats.LongTailProviders)

	return stats, pages
}

func describeKeyAlgorithm(k KeyRecord) string {
	if alg := strings.TrimSpace(k.Alg); alg != "" {
		return alg
	}
	if crv := strings.TrimSpace(k.Crv); crv != "" {
		return crv
	}
	if kty := strings.TrimSpace(k.Kty); kty != "" {
		return kty
	}
	return "Unspecified"
}

// isP256Key reports whether a JWK represents a NIST P-256 (secp256r1 / ES256) key.
func isP256Key(kty, crv, alg string) bool {
	if strings.EqualFold(strings.TrimSpace(crv), "P-256") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(kty), "EC") && strings.EqualFold(strings.TrimSpace(alg), "ES256")
}

// isECC256Key reports whether a JWK uses a 256-bit elliptic curve (P-256, secp256k1, Ed25519, or X25519).
func isECC256Key(kty, crv, alg string) bool {
	if isP256Key(kty, crv, alg) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(crv)) {
	case "p-256", "secp256k1", "ed25519", "x25519":
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "ES256", "ES256K", "ED25519":
		return true
	}
	return false
}
