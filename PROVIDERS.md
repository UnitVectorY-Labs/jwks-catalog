# Programmatic Identity Provider Signals

This catalog programmatically identifies managed identity platforms and self-hosted OIDC/OAuth 2.0 server implementations using deterministic signals from [jwks-observer](https://github.com/UnitVectorY-Labs/jwks-observer) crawl data (`status.json`, `*-headers.json`, `oidc.json`, `oauth-authorization-server.json`) and configured endpoint URLs in `data/services.yaml`.

All provider definitions and detection logic live in [`providers.go`](./providers.go). Official provider icons and attribution live in [`assets/providers/SOURCES.md`](./assets/providers/SOURCES.md).

## Visibility & Graduation Threshold

The build applies `FeaturedProviderThreshold = 5`:

- **Featured providers (`>= 5` matched services):** Displayed in the home page distribution table, filterable in the left sidebar dropdown, shown with their logo in the sidebar and on service pages, and given a dedicated `provider-{id}.html` page.
- **Long-tail tracked providers (`1–4` matched services):** Still programmatically detected, displayed with their logo in the sidebar and on individual service pages, listed in the **Identity providers** tab's long-tail section, and given a dedicated `provider-{id}.html` page — but omitted from the home page summary table and sidebar filter dropdown until they reach 5 cataloged services, at which point they graduate automatically.

## Currently Tracked Providers

### Featured (`>= 5` services)

| ID | Provider | Category | Primary Programmatic Signals |
|---|---|---|---|
| `auth0` | Auth0 | Managed IdP | `X-Auth0-L` / `X-Auth0-RequestId` headers, `mfa_challenge_endpoint` (`/mfa/challenge`), `*.auth0.com` |
| `okta` | Okta | Managed IdP | `X-Okta-Request-Id` header, `/oauth2/v1/keys` (or `/oauth2/{server}/v1/keys` + `/v1/authorize`), `*.okta.com` (excluding Auth0-hosted tenants) |
| `shopify` | Shopify | Platform / Identity | `shopify.com/authentication/{shop-id}/...` + `protected_resources` |
| `duende` | Duende / IdentityServer | Open-source / .NET OIDC | JWKS path `/.well-known/openid-configuration/jwks` |
| `ping` | Ping Identity / ForgeRock | Enterprise IdP | `X-ForgeRock-TransactionId`, `/am/oauth2/*`, `ping_end_session_endpoint`, `ping_revoked_sris_endpoint`, `/pf/JWKS`, `/as/authorization.oauth2` |
| `ory` | Ory Hydra | Open-source OIDC | `credentials_endpoint_draft_00`, or `/oauth2/auth` + `/oauth2/sessions/logout` |
| `openiddict` | OpenIddict | Open-source / .NET OIDC | `/.well-known/jwks` + `/connect/authorize`, `/umbraco/delivery/api/v1/security/member/authorize`, or `/api/episerver/connect/authorize` |
| `doorkeeper` | Doorkeeper | Open-source / Ruby OIDC | `/oauth/discovery/keys` + `/oauth/authorize` |
| `salesforce` | Salesforce | Enterprise / Cloud Platform | `X-Sfdc-Edge-Cache` / `X-Sfdc-Request-Id` headers, or `/services/oauth2/authorize` + `/id/keys` |
| `shibboleth` | Shibboleth | Open-source / Higher-Ed IdP | `/idp/profile/oidc/keyset` and `/idp/profile/oidc/authorize` |
| `cloudflare` | Cloudflare Access | Zero-Trust Access | `/cdn-cgi/access/certs` or `*.cloudflareaccess.com` |
| `workos` | WorkOS AuthKit | Managed IdP | `/oauth2/jwks` + `/oauth2/authorize` + `/oauth2/token` with AuthKit CSP signature |
| `spring` | Spring Authorization Server | Open-source / Java OIDC | `/oauth2/jwks` + `/oauth2/authorize` + `/oauth2/token` + `/connect/logout` |
| `node-oidc-provider` | node-oidc-provider | Open-source / Node.js OIDC | `/jwks` + `/auth` + `/token` + `/session/end` (or `/oidc/*` prefix) |

### Long-Tail Tracked (`< 5` services; auto-graduates at `>= 5`)

| ID | Provider | Primary Programmatic Signals |
|---|---|---|
| `akamai` | Akamai Identity Cloud | `agent_smith_url` + `certs_uri` in OIDC metadata |
| `better-auth` | Better Auth | `/api/auth/jwks` + `/api/auth/oauth2/authorize` + `/api/auth/oauth2/token` |
| `frontegg` | Frontegg | `/identity/resources/users/v2/me` + `/oauth/authorize` |
| `casdoor` | Casdoor | `/.well-known/jwks` + `/login/oauth/authorize` + `/api/login/oauth/access_token` + `/api/userinfo` |
| `fusionauth` | FusionAuth | `/.well-known/jwks.json` + `/oauth2/{authorize,token,userinfo,logout}` with `device_authorization_endpoint` and `backchannel_logout_supported` |
| `keycloak` | Keycloak | `/protocol/openid-connect/certs` or `/protocol/openid-connect/auth` |
| `reachfive` | ReachFive | `service_documentation` (`developer.reachfive.com`) or `/identity/v1/{userinfo,logout}` |
| `zitadel` | Zitadel | `/oauth/v2/{keys,authorize,token}` + `/oidc/v1/userinfo` |
| `entra` | Microsoft Entra ID | `X-Ms-Ests-Server` header or `*.microsoftonline.com` / `*.b2clogin.com` |

## Potential Future Candidates

These identity platforms and OIDC implementations are worth monitoring as the catalog grows, but are not yet implemented because either zero cataloged services currently expose a clean signature or their public discovery documents require an additional crawler header allowlist in `jwks-observer` to avoid false positives:

- **AWS Cognito**: Recognizable by `cognito-idp.{region}.amazonaws.com/{pool-id}` issuers or `*.amazoncognito.com` authorization endpoints (no public catalog entries currently match).
- **Clerk**: Custom domains serve `/.well-known/jwks.json` without distinctive OIDC fields; reliable detection on custom domains would likely require adding a Clerk-specific response header (if emitted) to `jwks-observer`.
- **Supabase Auth**: Recognizable by `/auth/v1/.well-known/jwks.json` or `*.supabase.co` hosts (currently only 1 first-party entry).
- **WP OAuth Server (WordPress)**: `/.well-known/keys/` + `/oauth/authorize/` + `/oauth/token/` + `/oauth/me/` + `/oauth/destroy/` (~3 sites observed; worth evaluating if adoption grows).
- **OneLogin**: `*.onelogin.com` or `/oidc/2/certs`.
- **PingOne**: `auth.pingone.{com,eu,asia,ca}` or `/as/jwks` + `/as/authorize` (could be added under `ping` once observed).
- **SAP Customer Data Cloud (Gigya)**, **WSO2 Identity Server**, **ADFS** (`/adfs/`), **Apereo CAS** (`/cas/oidc/`), **Curity**, **Gluu / Janssen** (`/oxauth/`), **Stytch**, **Descope**, **Kinde**, **Logto**, **CyberArk**, **IBM Verify**, and **Oracle IDCS**.
