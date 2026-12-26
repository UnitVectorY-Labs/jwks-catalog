package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/xml"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultKeyHistorySize is the default number of recent keys to show in the history.
	DefaultKeyHistorySize = 10
)

// KeyRecord represents a single key's history for template rendering.
type KeyRecord struct {
	Kid                    string
	Kty                    string
	Use                    string
	Alg                    string
	Crv                    string
	Status                 string // "active" or "inactive"
	DaysActive             int
	FirstObserved          time.Time
	LastObserved           *time.Time // Pointer to handle null for ongoing keys
	FirstObservedFormatted string
	LastObservedFormatted  string
	KeyLength              int // Key length in bits
}

// KeyFile is the JSON structure for a key file from the observer.
type KeyFile struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg"`
	Crv string `json:"crv,omitempty"`
	Kid string `json:"kid"`

	// Attributes for key history
	FirstObserved time.Time  `json:"first_observed"`
	LastObserved  *time.Time `json:"last_observed,omitempty"`

	// For RSA
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// For EC
	X string `json:"x,omitempty"`
	Y string `json:"y,omitempty"`

	// For AKP (RFC 9964 post-quantum keys such as ML-DSA)
	Pub string `json:"pub,omitempty"`
}

// Service represents a JWKS service.
type Service struct {
	Id                          string             `yaml:"id"`
	Name                        string             `yaml:"name"`
	OpenIDConfiguration         string             `yaml:"openid-configuration"`
	OAuthAuthorizationServerURI string             `yaml:"oauth-authorization-server"`
	JWKSURI                     string             `yaml:"jwks_uri"`
	Aliases                     []string           `yaml:"aliases,omitempty"`
	Providers                   []DetectedProvider `yaml:"-"`
	ProviderEvidence            []ProviderEvidence `yaml:"-"`
}

type DetectedProvider struct {
	ID       string
	Name     string
	IconFile string
}

// ProviderEvidence records a distinctive signal seen on a crawled endpoint.
type ProviderEvidence struct {
	ProviderID   string
	ProviderName string
	SignalKind   string
	Header       string
	Endpoint     string
	URL          string
}

type ProviderEvidenceRow struct {
	Provider   string
	SignalKind string
	Header     string
	OIDC       bool
	OAuth      bool
	JWKS       bool
}

// AliasDisplay holds an alias domain and its OIDC discovery URL for template rendering.
type AliasDisplay struct {
	Domain              string
	OpenIDConfiguration string
}

// ServicePageData holds all the data needed to render a service page.
type ServicePageData struct {
	Service
	ActiveKeys            []KeyRecord
	InactiveKeys          []KeyRecord
	DefaultKeyHistorySize int
	AliasDisplays         []AliasDisplay
	ProviderEvidenceRows  []ProviderEvidenceRow
}

// DistributionRow represents one row in a key family, curve, or algorithm distribution table.
type DistributionRow struct {
	Label                 string
	Code                  string
	Detail                string
	ServiceCount          int
	ServiceCountFormatted string
	ServicePercent        string
	ServiceBarPct         string
	KeyCount              int
	KeyCountFormatted     string
	KeyPercent            string
	IsPostQuantum         bool
	IsECC256              bool
}

// AlgorithmStats holds high-level active key and algorithm statistics from jwks-observer.
type AlgorithmStats struct {
	Available                bool
	TotalServices            int
	SuccessfulCrawls         int
	ServicesWithActiveKeys   int
	MultiFamilyServices      int
	ActiveKeyCount           int
	ActiveKeyCountFormatted  string
	RetiredKeyCount          int
	RetiredKeyCountFormatted string
	P256Services             int
	P256ServicePercent       string
	P256Keys                 int
	P256KeysFormatted        string
	ECC256Services           int
	ECC256ServicePercent     string
	ECC256Keys               int
	ECC256KeysFormatted      string
	PostQuantumServices      int
	PostQuantumKeys          int
	KeyFamilies              []DistributionRow
	Curves                   []DistributionRow
	Algorithms               []DistributionRow
}

// serviceKeyData caches loaded observer key data for a single service.
type serviceKeyData struct {
	activeKeys    []KeyRecord
	inactiveKeys  []KeyRecord
	inactiveTotal int
	jwksOK        bool
}

// HomeData holds summary counts and statistics for the catalog home and overview tabs.
type HomeData struct {
	TotalServices       int
	OIDCCount           int
	OAuthCount          int
	ProviderSignalCount int
	ActiveTab           string
	ProviderStats       ProviderStats
	AlgorithmStats      AlgorithmStats
}

// Data holds the list of services and content
type Data struct {
	Services             []Service     `yaml:"services"`
	SidebarProviders     []ProviderRow `yaml:"-"`
	MiscProviderServices int           `yaml:"-"`
	UnidentifiedServices int           `yaml:"-"`
	Content              template.HTML // Added Content field
	PageTitle            string        `yaml:"-"`
	ActiveServiceID      string        `yaml:"-"`
	TotalServices        int           `yaml:"-"`
	LastUpdated          string        `yaml:"-"`
}

// SitemapURL represents a single URL entry in sitemap.xml
type SitemapURL struct {
	Loc        string `xml:"loc"`
	LastMod    string `xml:"lastmod,omitempty"`
	ChangeFreq string `xml:"changefreq,omitempty"`
	Priority   string `xml:"priority,omitempty"`
}

// Sitemap represents the sitemap.xml structure
type Sitemap struct {
	XMLName xml.Name     `xml:"urlset"`
	Xmlns   string       `xml:"xmlns,attr"`
	URLs    []SitemapURL `xml:"url"`
}

// RobotsTxt represents the robots.txt content
type RobotsTxt struct {
	SitemapURL string
	Disallow   []string
}

// copyFile copies a file from source to destination.
func copyFile(source, destination string) error {
	srcFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	destFile, err := os.Create(destination)
	if err != nil {
		return err
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, srcFile)
	return err
}

func validateServices(data *Data) error {
	seenIds := make(map[string]bool)
	seenNames := make(map[string]bool)
	seenJWKS := make(map[string]bool)
	seenOIDC := make(map[string]bool)
	seenOAuthAuthorizationServer := make(map[string]bool)
	seenAliases := make(map[string]bool)

	for _, service := range data.Services {
		// Check required fields
		if service.Id == "" {
			return fmt.Errorf("service is missing required 'id' field: %v", service)
		}
		if service.Name == "" {
			return fmt.Errorf("service is missing required 'name' field (id: %s)", service.Id)
		}
		if service.JWKSURI == "" {
			return fmt.Errorf("service is missing required 'jwks_uri' field (id: %s)", service.Id)
		}

		// Check for duplicate ID
		if seenIds[service.Id] {
			return fmt.Errorf("duplicate service ID found: %s", service.Id)
		}
		seenIds[service.Id] = true

		// Check for duplicate Name
		if seenNames[service.Name] {
			return fmt.Errorf("duplicate service Name found: %s (id: %s)", service.Name, service.Id)
		}
		seenNames[service.Name] = true

		// Check for duplicate JWKS URI
		if seenJWKS[service.JWKSURI] {
			return fmt.Errorf("duplicate JWKS URI found: %s (service: %s)", service.JWKSURI, service.Id)
		}
		seenJWKS[service.JWKSURI] = true

		// Check for duplicate OpenID Configuration if present
		if service.OpenIDConfiguration != "" {
			if seenOIDC[service.OpenIDConfiguration] {
				return fmt.Errorf("duplicate OpenID Configuration URL found: %s (service: %s)", service.OpenIDConfiguration, service.Id)
			}
			seenOIDC[service.OpenIDConfiguration] = true
		}

		// Check for duplicate OAuth 2.0 Authorization Server Metadata URL if present
		if service.OAuthAuthorizationServerURI != "" {
			if seenOAuthAuthorizationServer[service.OAuthAuthorizationServerURI] {
				return fmt.Errorf("duplicate OAuth 2.0 Authorization Server Metadata URL found: %s (service: %s)", service.OAuthAuthorizationServerURI, service.Id)
			}
			seenOAuthAuthorizationServer[service.OAuthAuthorizationServerURI] = true
		}

		// Extract the domain from the OpenID Configuration URL for comparison
		oidcDomain := ""
		if service.OpenIDConfiguration != "" {
			if u, err := url.Parse(service.OpenIDConfiguration); err == nil {
				oidcDomain = u.Hostname()
			}
		}

		// Check aliases
		for _, alias := range service.Aliases {
			if alias == "" {
				return fmt.Errorf("service '%s' has an empty alias", service.Id)
			}
			// Alias should not match the service's own OIDC domain
			if alias == oidcDomain {
				return fmt.Errorf("alias '%s' matches the service's own OIDC domain (service: %s)", alias, service.Id)
			}
			// Check for duplicate aliases across all services
			if seenAliases[alias] {
				return fmt.Errorf("duplicate alias found: %s (service: %s)", alias, service.Id)
			}
			seenAliases[alias] = true
		}
	}

	return nil
}

func main() {
	validateFlag := flag.Bool("validate", false, "Validate the services.yaml configuration file")
	flag.Parse()

	// If validate flag is set, only perform validation
	if *validateFlag {
		data, err := loadServices("data/services.yaml")
		if err != nil {
			log.Fatalf("Error loading services: %v", err)
		}

		if err := validateServices(data); err != nil {
			log.Fatalf("Validation failed: %v", err)
		}
		fmt.Println("Configuration file is valid!")
		os.Exit(0)
	}

	// Retrieve the WEBSITE environment variable
	website := os.Getenv("WEBSITE")
	if website == "" {
		log.Fatal("Environment variable 'WEBSITE' is not set")
	}

	// Ensure the website URL does not have a trailing slash
	if website[len(website)-1] == '/' {
		website = website[:len(website)-1]
	}

	// Load services data
	data, err := loadServices("data/services.yaml")
	if err != nil {
		log.Fatalf("Error loading services: %v", err)
	}

	// Sort services by Id
	sort.Slice(data.Services, func(i, j int) bool {
		return data.Services[i].Id < data.Services[j].Id
	})
	observerPath := os.Getenv("JWKS_OBSERVER_PATH")
	var serviceKeys map[string]serviceKeyData
	if observerPath != "" {
		for i := range data.Services {
			if err := loadProviderEvidence(&data.Services[i], observerPath); err != nil {
				log.Printf("Warning: could not load provider evidence for '%s': %v", data.Services[i].Id, err)
			}
		}
		serviceKeys = loadAllServiceKeys(data.Services, observerPath)
	}

	// Parse templates
	mainTemplate, err := template.ParseFiles("templates/index.html")
	if err != nil {
		log.Fatalf("Error parsing main template: %v", err)
	}
	snippetTemplate, err := template.ParseFiles("templates/snippet.html")
	if err != nil {
		log.Fatalf("Error parsing snippet template: %v", err)
	}
	homeTemplate, err := template.ParseFiles("templates/home.html")
	if err != nil {
		log.Fatalf("Error parsing home template: %v", err)
	}
	providersTemplate, err := template.ParseFiles("templates/providers.html")
	if err != nil {
		log.Fatalf("Error parsing providers template: %v", err)
	}
	algorithmsTemplate, err := template.ParseFiles("templates/algorithms.html")
	if err != nil {
		log.Fatalf("Error parsing algorithms template: %v", err)
	}
	providerTemplate, err := template.ParseFiles("templates/provider.html")
	if err != nil {
		log.Fatalf("Error parsing provider template: %v", err)
	}
	navTemplate, err := template.ParseFiles("templates/nav.html")
	if err != nil {
		log.Fatalf("Error parsing nav template: %v", err)
	}

	// Create output directory
	outputDir := "output"
	snippetsDir := filepath.Join(outputDir, "snippets")
	if err := os.MkdirAll(snippetsDir, 0755); err != nil {
		log.Fatalf("Error creating output directory: %v", err)
	}

	// Copy static assets to the output directory
	for _, asset := range []struct{ src, dst string }{
		{"assets/uvy.css", "uvy.css"},
		{"assets/uvy.js", "uvy.js"},
		{"assets/style.css", "style.css"},
		{"assets/uvy-standalone-mark-light.svg", "uvy-standalone-mark-light.svg"},
		{"assets/uvy-standalone-mark-dark.svg", "uvy-standalone-mark-dark.svg"},
		{"LICENSE", "LICENSE"},
	} {
		if err := copyFile(asset.src, filepath.Join(outputDir, asset.dst)); err != nil {
			log.Fatalf("Error copying %s: %v", asset.src, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(outputDir, "providers"), 0755); err != nil {
		log.Fatalf("Error creating provider assets directory: %v", err)
	}
	for _, def := range providerDefinitions {
		if err := copyFile(filepath.Join("assets", "providers", def.IconFile), filepath.Join(outputDir, "providers", def.IconFile)); err != nil {
			log.Fatalf("Error copying %s logo (%s): %v", def.ID, def.IconFile, err)
		}
	}

	lastUpdated := time.Now().UTC().Format(time.RFC3339)
	homeData := HomeData{
		TotalServices: len(data.Services),
		ActiveTab:     "overview",
	}
	for _, service := range data.Services {
		if service.OpenIDConfiguration != "" {
			homeData.OIDCCount++
		}
		if service.OAuthAuthorizationServerURI != "" {
			homeData.OAuthCount++
		}
		if len(service.Providers) > 0 {
			homeData.ProviderSignalCount++
		}
	}
	var providerPages map[string]ProviderPageData
	if observerPath != "" {
		homeData.AlgorithmStats = computeAlgorithmStats(data.Services, serviceKeys)
		homeData.ProviderStats, providerPages = computeProviderStats(data.Services, serviceKeys, true)
	} else {
		homeData.ProviderStats, providerPages = computeProviderStats(data.Services, nil, false)
	}

	// Providers exposed individually in the sidebar filter dropdown. When building
	// without observer data, fall back to the registry entries so the UI stays valid.
	sidebarProviders := homeData.ProviderStats.SidebarProviders
	if len(sidebarProviders) == 0 && observerPath == "" {
		for _, def := range providerDefinitions {
			sidebarProviders = append(sidebarProviders, ProviderRow{ProviderDefinition: def, InSidebarFilter: true})
		}
	}

	renderStandaloneAndSnippet := func(snippetName, pageName, pageTitle string, tmpl *template.Template, tmplData any) {
		buf := new(bytes.Buffer)
		if err := tmpl.Execute(buf, tmplData); err != nil {
			log.Fatalf("Error executing template for %s: %v", pageName, err)
		}
		if err := os.WriteFile(filepath.Join(snippetsDir, snippetName), buf.Bytes(), 0644); err != nil {
			log.Fatalf("Error writing snippet %s: %v", snippetName, err)
		}
		pageOut, err := os.Create(filepath.Join(outputDir, pageName))
		if err != nil {
			log.Fatalf("Error creating page %s: %v", pageName, err)
		}
		defer pageOut.Close()
		shellData := Data{
			Services:             data.Services,
			SidebarProviders:     sidebarProviders,
			MiscProviderServices: homeData.ProviderStats.MiscProviderServices,
			UnidentifiedServices: homeData.ProviderStats.UnidentifiedServices,
			Content:              template.HTML(buf.String()),
			PageTitle:            pageTitle,
			TotalServices:        len(data.Services),
			LastUpdated:          lastUpdated,
		}
		if err := mainTemplate.Execute(pageOut, shellData); err != nil {
			log.Fatalf("Error executing main template for %s: %v", pageName, err)
		}
	}

	// Generate home overview, providers tab, and algorithms tab (both full pages and HTMX snippets)
	renderStandaloneAndSnippet("home.html", "index.html", "JWKS Catalog — UnitVectorY-Labs", homeTemplate, homeData)

	providersTabData := homeData
	providersTabData.ActiveTab = "providers"
	renderStandaloneAndSnippet("providers.html", "providers.html", "Identity Providers — JWKS Catalog — UnitVectorY-Labs", providersTemplate, providersTabData)

	algorithmsTabData := homeData
	algorithmsTabData.ActiveTab = "algorithms"
	renderStandaloneAndSnippet("algorithms.html", "algorithms.html", "Key Algorithms — JWKS Catalog — UnitVectorY-Labs", algorithmsTemplate, algorithmsTabData)

	// Generate dedicated provider pages for every observed provider
	for _, row := range homeData.ProviderStats.AllObservedProviders {
		pageData, ok := providerPages[row.ID]
		if !ok {
			continue
		}
		renderStandaloneAndSnippet(
			"provider-"+row.ID+".html",
			"provider-"+row.ID+".html",
			row.Name+" — Identity Provider — JWKS Catalog — UnitVectorY-Labs",
			providerTemplate,
			pageData,
		)
	}

	// Generate nav.html
	navFile := filepath.Join(outputDir, "nav.html")
	navOut, err := os.Create(navFile)
	if err != nil {
		log.Fatalf("Error creating nav file: %v", err)
	}
	defer navOut.Close()

	navData := Data{
		Services: data.Services,
	}

	if err := navTemplate.Execute(navOut, navData); err != nil {
		log.Fatalf("Error executing nav template: %v", err)
	}

	// Generate services for each service
	for _, service := range data.Services {
		// Build alias display data
		var aliasDisplays []AliasDisplay
		for _, alias := range service.Aliases {
			aliasDisplays = append(aliasDisplays, AliasDisplay{
				Domain:              alias,
				OpenIDConfiguration: "https://" + alias + "/.well-known/openid-configuration",
			})
		}

		pageData := ServicePageData{
			Service:               service,
			DefaultKeyHistorySize: DefaultKeyHistorySize,
			AliasDisplays:         aliasDisplays,
			ProviderEvidenceRows:  providerEvidenceRows(service.ProviderEvidence),
		}

		// Populate preloaded key history if observer path is set
		if observerPath != "" {
			if kd, ok := serviceKeys[service.Id]; ok {
				pageData.ActiveKeys = kd.activeKeys
				pageData.InactiveKeys = kd.inactiveKeys
			}
		}

		// Create the snippet file
		snippetFile := filepath.Join(snippetsDir, service.Id+".html")
		snippetOut, err := os.Create(snippetFile)
		if err != nil {
			log.Fatalf("Error creating service file for %s: %v", service.Name, err)
		}
		defer snippetOut.Close()

		// Capture snippet template output
		snippetBuffer := new(bytes.Buffer)
		if err := snippetTemplate.Execute(snippetBuffer, pageData); err != nil {
			log.Fatalf("Error executing snippet template for %s: %v", service.Name, err)
		}

		if err := snippetTemplate.Execute(snippetOut, pageData); err != nil {
			log.Fatalf("Error executing snippet template for %s: %v", service.Name, err)
		}

		// Create service file
		serviceFile := filepath.Join(outputDir, "service-"+service.Id+".html")
		serviceOut, err := os.Create(serviceFile)
		if err != nil {
			log.Fatalf("Error creating service file for %s: %v", service.Name, err)
		}
		defer serviceOut.Close()

		serviceData := Data{
			Services:             data.Services,
			SidebarProviders:     sidebarProviders,
			MiscProviderServices: homeData.ProviderStats.MiscProviderServices,
			UnidentifiedServices: homeData.ProviderStats.UnidentifiedServices,
			Content:              template.HTML(snippetBuffer.String()), // Assign snippet content
			PageTitle:            service.Name + " — JWKS Catalog — UnitVectorY-Labs",
			ActiveServiceID:      service.Id,
			TotalServices:        len(data.Services),
			LastUpdated:          lastUpdated,
		}

		if err := mainTemplate.Execute(serviceOut, serviceData); err != nil {
			log.Fatalf("Error executing snippet template for %s: %v", service.Name, err)
		}
	}

	// Generate sitemap.xml
	if err := generateSitemap(outputDir, website); err != nil {
		log.Fatalf("Error generating sitemap.xml: %v", err)
	}

	// Generate robots.txt
	if err := generateRobotsTxt(outputDir, website); err != nil {
		log.Fatalf("Error generating robots.txt: %v", err)
	}

	log.Println("Static files generated successfully!")
}

func loadServices(filename string) (*Data, error) {
	file, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var data Data
	if err := yaml.Unmarshal(file, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

func providerEvidenceRows(evidence []ProviderEvidence) []ProviderEvidenceRow {
	bySignal := make(map[string]*ProviderEvidenceRow)
	for _, item := range evidence {
		key := item.ProviderID + ":" + item.SignalKind + ":" + item.Header
		row := bySignal[key]
		if row == nil {
			kind := item.SignalKind
			if kind == "" {
				kind = "Response header"
			}
			row = &ProviderEvidenceRow{Provider: item.ProviderName, SignalKind: kind, Header: item.Header}
			bySignal[key] = row
		}
		switch item.Endpoint {
		case "OpenID configuration":
			row.OIDC = true
		case "OAuth 2.0 authorization server metadata":
			row.OAuth = true
		case "JWKS":
			row.JWKS = true
		}
	}
	rows := make([]ProviderEvidenceRow, 0, len(bySignal))
	for _, row := range bySignal {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Provider != rows[j].Provider {
			return rows[i].Provider < rows[j].Provider
		}
		if rows[i].SignalKind != rows[j].SignalKind {
			return rows[i].SignalKind < rows[j].SignalKind
		}
		return rows[i].Header < rows[j].Header
	})
	return rows
}

func generateSitemap(outputDir, website string) error {
	var sitemap Sitemap
	sitemap.Xmlns = "http://www.sitemaps.org/schemas/sitemap/0.9"

	// Collect all .html files in outputDir excluding /snippets
	err := filepath.Walk(outputDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		// Skip files in /snippets
		relPath, err := filepath.Rel(outputDir, path)
		if err != nil {
			return err
		}
		if filepath.Dir(relPath) == "snippets" {
			return nil
		}

		// Include only .html files
		if filepath.Ext(info.Name()) == ".html" {
			url := SitemapURL{
				Loc:     website + "/" + relPath,
				LastMod: info.ModTime().Format("2006-01-02"),
			}
			// Special cases for index.html
			if info.Name() == "index.html" {
				url.Loc = website + "/"
			}
			sitemap.URLs = append(sitemap.URLs, url)
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Sort URLs alphabetically
	sort.Slice(sitemap.URLs, func(i, j int) bool {
		return sitemap.URLs[i].Loc < sitemap.URLs[j].Loc
	})

	// Create sitemap.xml file
	sitemapFile := filepath.Join(outputDir, "sitemap.xml")
	sitemapOut, err := os.Create(sitemapFile)
	if err != nil {
		return err
	}
	defer sitemapOut.Close()

	// Marshal sitemap to XML with indentation
	xmlData, err := xml.MarshalIndent(sitemap, "", "  ")
	if err != nil {
		return err
	}

	// Add XML header
	finalSitemap := []byte(xml.Header + string(xmlData))
	if _, err := sitemapOut.Write(finalSitemap); err != nil {
		return err
	}

	log.Println("sitemap.xml generated successfully.")
	return nil
}

func generateRobotsTxt(outputDir, website string) error {
	robots := RobotsTxt{
		SitemapURL: website + "/sitemap.xml",
		Disallow:   []string{"/snippets"},
	}

	// Parse robots.txt template from file
	tmpl, err := template.ParseFiles("templates/robots.txt")
	if err != nil {
		return err
	}

	// Create robots.txt file
	robotsFile := filepath.Join(outputDir, "robots.txt")
	robotsOut, err := os.Create(robotsFile)
	if err != nil {
		return err
	}
	defer robotsOut.Close()

	// Execute template
	if err := tmpl.Execute(robotsOut, robots); err != nil {
		return err
	}

	log.Println("robots.txt generated successfully.")
	return nil
}

// loadAllServiceKeys loads observer key history and latest JWKS status once for all services.
func loadAllServiceKeys(services []Service, observerPath string) map[string]serviceKeyData {
	result := make(map[string]serviceKeyData, len(services))
	for _, service := range services {
		kd, err := loadServiceKeyData(service.Id, observerPath)
		if err != nil {
			log.Printf("Warning: could not load key history for service '%s': %v", service.Id, err)
			continue
		}
		result[service.Id] = kd
	}
	return result
}

// loadKeyHistory loads, processes, and sorts the key history for a service.
func loadKeyHistory(serviceID, observerPath string) ([]KeyRecord, []KeyRecord, error) {
	kd, err := loadServiceKeyData(serviceID, observerPath)
	if err != nil {
		return nil, nil, err
	}
	return kd.activeKeys, kd.inactiveKeys, nil
}

// loadServiceKeyData loads active keys, recent inactive keys, total retired count,
// and latest JWKS fetch status for a service.
func loadServiceKeyData(serviceID, observerPath string) (serviceKeyData, error) {
	var result serviceKeyData
	serviceDataPath := filepath.Join(observerPath, "data", serviceID)
	if _, err := os.Stat(serviceDataPath); os.IsNotExist(err) {
		return result, nil // No observer data for this service, skip silently.
	}

	// Check latest JWKS crawl status in status.json
	if statusData, err := os.ReadFile(filepath.Join(serviceDataPath, "status.json")); err == nil {
		var statuses map[string]struct {
			StatusCode int `json:"status_code"`
		}
		if err := json.Unmarshal(statusData, &statuses); err == nil {
			result.jwksOK = statuses["jwks"].StatusCode == 200
		}
	}

	keysPath := filepath.Join(serviceDataPath, "keys")
	keyFiles, err := os.ReadDir(keysPath)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return result, fmt.Errorf("could not read keys directory: %w", err)
	}

	var allKeys []KeyRecord
	for _, kf := range keyFiles {
		if filepath.Ext(kf.Name()) != ".json" {
			continue
		}

		keyFilePath := filepath.Join(keysPath, kf.Name())
		keyData, err := os.ReadFile(keyFilePath)
		if err != nil {
			log.Printf("Warning: could not read key file %s: %v", keyFilePath, err)
			continue
		}

		var keyFile KeyFile
		if err := json.Unmarshal(keyData, &keyFile); err != nil {
			log.Printf("Warning: could not parse key file %s: %v", keyFilePath, err)
			continue
		}

		status := "inactive"
		if keyFile.LastObserved == nil {
			status = "active"
		}

		lastObservedFormatted := ""
		if keyFile.LastObserved != nil {
			lastObservedFormatted = keyFile.LastObserved.Format("2006-01-02")
		}

		allKeys = append(allKeys, KeyRecord{
			Kid:                    keyFile.Kid,
			Kty:                    keyFile.Kty,
			Use:                    keyFile.Use,
			Alg:                    keyFile.Alg,
			Crv:                    keyFile.Crv,
			Status:                 status,
			FirstObserved:          keyFile.FirstObserved,
			LastObserved:           keyFile.LastObserved,
			DaysActive:             calculateDaysActive(keyFile.FirstObserved, keyFile.LastObserved),
			FirstObservedFormatted: keyFile.FirstObserved.Format("2006-01-02"),
			LastObservedFormatted:  lastObservedFormatted,
			KeyLength:              calculateKeyLength(&keyFile),
		})
	}

	var activeKeys, inactiveKeys []KeyRecord
	for _, key := range allKeys {
		if key.Status == "active" {
			activeKeys = append(activeKeys, key)
		} else {
			inactiveKeys = append(inactiveKeys, key)
		}
	}

	// Sort active keys by FirstObserved (newest first)
	sort.Slice(activeKeys, func(i, j int) bool {
		return activeKeys[i].FirstObserved.After(activeKeys[j].FirstObserved)
	})

	// Sort inactive keys by LastObserved (newest first)
	sort.Slice(inactiveKeys, func(i, j int) bool {
		if inactiveKeys[i].LastObserved == nil || inactiveKeys[j].LastObserved == nil {
			return false // Should not happen for inactive keys
		}
		return (*inactiveKeys[i].LastObserved).After(*inactiveKeys[j].LastObserved)
	})

	result.inactiveTotal = len(inactiveKeys)

	// Limit inactive keys to the most recent N
	if len(inactiveKeys) > DefaultKeyHistorySize {
		inactiveKeys = inactiveKeys[:DefaultKeyHistorySize]
	}

	result.activeKeys = activeKeys
	result.inactiveKeys = inactiveKeys

	return result, nil
}

// isPostQuantumKey reports whether a JWK key type or algorithm identifier corresponds
// to a recognized post-quantum cryptographic algorithm (e.g. RFC 9964 AKP / ML-DSA, SLH-DSA).
func isPostQuantumKey(kty, alg string) bool {
	upperKty := strings.ToUpper(strings.TrimSpace(kty))
	if upperKty == "AKP" {
		return true
	}
	upperAlg := strings.ToUpper(strings.TrimSpace(alg))
	if upperAlg == "" {
		return false
	}
	for _, prefix := range []string{
		"ML-DSA",
		"SLH-DSA",
		"FN-DSA",
		"ML-KEM",
		"DILITHIUM",
		"FALCON",
		"SPHINCS",
		"KYBER",
	} {
		if strings.HasPrefix(upperAlg, prefix) {
			return true
		}
	}
	return false
}

// computeAlgorithmStats computes high-level active key family, algorithm, and
// post-quantum adoption statistics across services with successful latest JWKS crawls.
func computeAlgorithmStats(services []Service, keyData map[string]serviceKeyData) AlgorithmStats {
	stats := AlgorithmStats{
		TotalServices: len(services),
	}
	if len(keyData) == 0 {
		return stats
	}

	familyServices := make(map[string]int)
	familyKeys := make(map[string]int)
	curveServiceSets := make(map[string]map[string]bool)
	curveKeys := make(map[string]int)
	algServiceSets := make(map[string]map[string]bool)
	algKeys := make(map[string]int)

	for _, service := range services {
		kd, ok := keyData[service.Id]
		if !ok || !kd.jwksOK {
			continue
		}
		stats.SuccessfulCrawls++
		stats.RetiredKeyCount += kd.inactiveTotal

		if len(kd.activeKeys) == 0 {
			continue
		}
		stats.ServicesWithActiveKeys++

		seenFamilies := make(map[string]bool)
		serviceHasPQ := false
		serviceHasP256 := false
		serviceHasECC256 := false

		for _, key := range kd.activeKeys {
			stats.ActiveKeyCount++
			isPQ := isPostQuantumKey(key.Kty, key.Alg)
			if isPQ {
				stats.PostQuantumKeys++
				serviceHasPQ = true
			}
			if isP256Key(key.Kty, key.Crv, key.Alg) {
				stats.P256Keys++
				serviceHasP256 = true
			}
			if isECC256Key(key.Kty, key.Crv, key.Alg) {
				stats.ECC256Keys++
				serviceHasECC256 = true
			}

			fam := strings.TrimSpace(key.Kty)
			if isPQ {
				fam = "PQC"
			} else if fam == "" {
				fam = "Other"
			}
			familyKeys[fam]++
			seenFamilies[fam] = true

			if crv := strings.TrimSpace(key.Crv); crv != "" {
				curveKeys[crv]++
				if curveServiceSets[crv] == nil {
					curveServiceSets[crv] = make(map[string]bool)
				}
				curveServiceSets[crv][service.Id] = true
			}

			alg := strings.TrimSpace(key.Alg)
			algKeys[alg]++
			if algServiceSets[alg] == nil {
				algServiceSets[alg] = make(map[string]bool)
			}
			algServiceSets[alg][service.Id] = true
		}

		if serviceHasPQ {
			stats.PostQuantumServices++
		}
		if serviceHasP256 {
			stats.P256Services++
		}
		if serviceHasECC256 {
			stats.ECC256Services++
		}
		if len(seenFamilies) > 1 {
			stats.MultiFamilyServices++
		}
		for fam := range seenFamilies {
			familyServices[fam]++
		}
	}

	if stats.ServicesWithActiveKeys == 0 {
		return stats
	}
	stats.Available = true
	stats.ActiveKeyCountFormatted = formatInt(stats.ActiveKeyCount)
	stats.RetiredKeyCountFormatted = formatInt(stats.RetiredKeyCount)
	stats.P256ServicePercent = formatPercent(stats.P256Services, stats.ServicesWithActiveKeys)
	stats.P256KeysFormatted = formatInt(stats.P256Keys)
	stats.ECC256ServicePercent = formatPercent(stats.ECC256Services, stats.ServicesWithActiveKeys)
	stats.ECC256KeysFormatted = formatInt(stats.ECC256Keys)

	// Build key family distribution rows (classical families sorted by service count, then PQC)
	familyMeta := map[string]struct{ label, code, detail string }{
		"RSA": {"RSA", "RSA", "RS256, PS256, RSA-OAEP"},
		"EC":  {"Elliptic Curve", "EC", "P-256, P-384, P-521, secp256k1"},
		"OKP": {"Octet Key Pair", "OKP", "Ed25519, X25519"},
		"oct": {"Symmetric", "oct", "HMAC"},
	}

	var classicalFamilies []string
	for fam := range familyServices {
		if fam == "PQC" {
			continue
		}
		classicalFamilies = append(classicalFamilies, fam)
	}
	sort.Slice(classicalFamilies, func(i, j int) bool {
		a, b := classicalFamilies[i], classicalFamilies[j]
		if familyServices[a] != familyServices[b] {
			return familyServices[a] > familyServices[b]
		}
		if familyKeys[a] != familyKeys[b] {
			return familyKeys[a] > familyKeys[b]
		}
		return a < b
	})

	for _, fam := range classicalFamilies {
		meta, ok := familyMeta[fam]
		label, code, detail := fam, fam, ""
		if ok {
			label, code, detail = meta.label, meta.code, meta.detail
		}
		sc := familyServices[fam]
		kc := familyKeys[fam]
		stats.KeyFamilies = append(stats.KeyFamilies, DistributionRow{
			Label:                 label,
			Code:                  code,
			Detail:                detail,
			ServiceCount:          sc,
			ServiceCountFormatted: formatInt(sc),
			ServicePercent:        formatPercent(sc, stats.ServicesWithActiveKeys),
			ServiceBarPct:         formatBarPct(sc, stats.ServicesWithActiveKeys),
			KeyCount:              kc,
			KeyCountFormatted:     formatInt(kc),
			KeyPercent:            formatPercent(kc, stats.ActiveKeyCount),
		})
	}

	// Always include Post-Quantum row so 0% baseline is explicit
	stats.KeyFamilies = append(stats.KeyFamilies, DistributionRow{
		Label:                 "Post-Quantum",
		Code:                  "AKP / PQC",
		Detail:                "ML-DSA (RFC 9964), SLH-DSA",
		ServiceCount:          stats.PostQuantumServices,
		ServiceCountFormatted: formatInt(stats.PostQuantumServices),
		ServicePercent:        formatPercent(stats.PostQuantumServices, stats.ServicesWithActiveKeys),
		ServiceBarPct:         formatBarPct(stats.PostQuantumServices, stats.ServicesWithActiveKeys),
		KeyCount:              stats.PostQuantumKeys,
		KeyCountFormatted:     formatInt(stats.PostQuantumKeys),
		KeyPercent:            formatPercent(stats.PostQuantumKeys, stats.ActiveKeyCount),
		IsPostQuantum:         true,
	})

	// Build elliptic curve distribution (highlighting 256-bit curves)
	curveMeta := map[string]struct {
		label  string
		detail string
		is256  bool
	}{
		"P-256":     {"NIST P-256", "256-bit EC (secp256r1 / ES256) — targeted by 2026–2027 deprecation advisories", true},
		"Ed25519":   {"Ed25519", "256-bit OKP (EdDSA / Curve25519)", true},
		"X25519":    {"X25519", "256-bit OKP key agreement (Curve25519)", true},
		"secp256k1": {"secp256k1", "256-bit EC (ES256K)", true},
		"P-384":     {"NIST P-384", "384-bit EC (secp384r1 / ES384)", false},
		"P-521":     {"NIST P-521", "521-bit EC (secp521r1 / ES512)", false},
		"Ed448":     {"Ed448", "448-bit OKP (EdDSA)", false},
	}
	var curveNames []string
	for crv := range curveServiceSets {
		curveNames = append(curveNames, crv)
	}
	sort.Slice(curveNames, func(i, j int) bool {
		a, b := curveNames[i], curveNames[j]
		if len(curveServiceSets[a]) != len(curveServiceSets[b]) {
			return len(curveServiceSets[a]) > len(curveServiceSets[b])
		}
		if curveKeys[a] != curveKeys[b] {
			return curveKeys[a] > curveKeys[b]
		}
		return a < b
	})
	for _, crv := range curveNames {
		sc := len(curveServiceSets[crv])
		kc := curveKeys[crv]
		meta, ok := curveMeta[crv]
		label, detail, is256 := crv, "", isECC256Key("", crv, "")
		if ok {
			label, detail, is256 = meta.label, meta.detail, meta.is256
		}
		stats.Curves = append(stats.Curves, DistributionRow{
			Label:                 label,
			Code:                  crv,
			Detail:                detail,
			ServiceCount:          sc,
			ServiceCountFormatted: formatInt(sc),
			ServicePercent:        formatPercent(sc, stats.ServicesWithActiveKeys),
			ServiceBarPct:         formatBarPct(sc, stats.ServicesWithActiveKeys),
			KeyCount:              kc,
			KeyCountFormatted:     formatInt(kc),
			KeyPercent:            formatPercent(kc, stats.ActiveKeyCount),
			IsECC256:              is256,
		})
	}

	// Build top declared algorithms distribution (top 6 + Other declared + Unspecified)
	var declaredAlgs []string
	for alg := range algServiceSets {
		if alg == "" {
			continue
		}
		declaredAlgs = append(declaredAlgs, alg)
	}
	sort.Slice(declaredAlgs, func(i, j int) bool {
		a, b := declaredAlgs[i], declaredAlgs[j]
		if len(algServiceSets[a]) != len(algServiceSets[b]) {
			return len(algServiceSets[a]) > len(algServiceSets[b])
		}
		if algKeys[a] != algKeys[b] {
			return algKeys[a] > algKeys[b]
		}
		return a < b
	})

	const maxTopAlgorithms = 6
	limit := len(declaredAlgs)
	if limit > maxTopAlgorithms {
		limit = maxTopAlgorithms
	}
	for _, alg := range declaredAlgs[:limit] {
		sc := len(algServiceSets[alg])
		kc := algKeys[alg]
		stats.Algorithms = append(stats.Algorithms, DistributionRow{
			Label:                 alg,
			Code:                  alg,
			ServiceCount:          sc,
			ServiceCountFormatted: formatInt(sc),
			ServicePercent:        formatPercent(sc, stats.ServicesWithActiveKeys),
			ServiceBarPct:         formatBarPct(sc, stats.ServicesWithActiveKeys),
			KeyCount:              kc,
			KeyCountFormatted:     formatInt(kc),
			KeyPercent:            formatPercent(kc, stats.ActiveKeyCount),
			IsPostQuantum:         isPostQuantumKey("", alg),
		})
	}

	if len(declaredAlgs) > maxTopAlgorithms {
		otherServices := make(map[string]bool)
		otherKeys := 0
		for _, alg := range declaredAlgs[maxTopAlgorithms:] {
			otherKeys += algKeys[alg]
			for sid := range algServiceSets[alg] {
				otherServices[sid] = true
			}
		}
		sc := len(otherServices)
		stats.Algorithms = append(stats.Algorithms, DistributionRow{
			Label:                 "Other declared",
			Detail:                fmt.Sprintf("%d additional algorithms", len(declaredAlgs)-maxTopAlgorithms),
			ServiceCount:          sc,
			ServiceCountFormatted: formatInt(sc),
			ServicePercent:        formatPercent(sc, stats.ServicesWithActiveKeys),
			ServiceBarPct:         formatBarPct(sc, stats.ServicesWithActiveKeys),
			KeyCount:              otherKeys,
			KeyCountFormatted:     formatInt(otherKeys),
			KeyPercent:            formatPercent(otherKeys, stats.ActiveKeyCount),
		})
	}

	if unspecKeys := algKeys[""]; unspecKeys > 0 {
		sc := len(algServiceSets[""])
		stats.Algorithms = append(stats.Algorithms, DistributionRow{
			Label:                 "Unspecified",
			Detail:                "Key omits alg; relies on kty / crv",
			ServiceCount:          sc,
			ServiceCountFormatted: formatInt(sc),
			ServicePercent:        formatPercent(sc, stats.ServicesWithActiveKeys),
			ServiceBarPct:         formatBarPct(sc, stats.ServicesWithActiveKeys),
			KeyCount:              unspecKeys,
			KeyCountFormatted:     formatInt(unspecKeys),
			KeyPercent:            formatPercent(unspecKeys, stats.ActiveKeyCount),
		})
	}

	return stats
}

// formatInt formats a non-negative integer with thousands separators (e.g. 2561 -> "2,561").
func formatInt(n int) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	rem := len(s) % 3
	if rem > 0 {
		out = append(out, s[:rem]...)
	}
	for i := rem; i < len(s); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}

func formatPercent(part, total int) string {
	if total <= 0 || part <= 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", float64(part)*100/float64(total))
}

func formatBarPct(part, total int) string {
	if total <= 0 || part <= 0 {
		return "0%"
	}
	return fmt.Sprintf("%.2f%%", float64(part)*100/float64(total))
}

// calculateDaysActive computes the number of days a key was active.
func calculateDaysActive(start time.Time, end *time.Time) int {
	until := time.Now()
	if end != nil {
		until = *end
	}
	duration := until.Sub(start)
	return int(duration.Hours() / 24)
}

// calculateKeyLength determines the key length in bits for different key types.
func calculateKeyLength(kf *KeyFile) int {
	switch kf.Kty {
	case "RSA":
		// N is base64url-encoded big-endian integer
		if kf.N == "" {
			return 0
		}
		nBytes, err := decodeBase64URL(kf.N)
		if err != nil {
			// The N value is not following the spec and cannot be decoded properly
			// We'll apply the transformations to convert it to base64url and then decode again
			// Remove the = padding if present from the end and substitue the + and / characters
			revisedN := kf.N
			if len(revisedN) > 0 && revisedN[len(revisedN)-1] == '=' {
				revisedN = revisedN[:len(revisedN)-1]
			}
			if len(revisedN) > 0 && revisedN[len(revisedN)-1] == '=' {
				revisedN = revisedN[:len(revisedN)-1]
			}
			revisedN = string(bytes.ReplaceAll([]byte(revisedN), []byte{'+'}, []byte{'-'}))
			revisedN = string(bytes.ReplaceAll([]byte(revisedN), []byte{'/'}, []byte{'_'}))
			nBytes, err = decodeBase64URL(string(revisedN))
			if err != nil {
				return 0
			}

			// We should really log the fact these sites aren't following the spec and include that warning
		}
		return len(nBytes) * 8
	case "EC":
		// Use curve name
		switch kf.Crv {
		case "P-256":
			return 256
		case "P-384":
			return 384
		case "P-521":
			return 521
		case "secp256k1":
			return 256
		}
		return 0
	case "oct":
		switch kf.Alg {
		case "HS256":
			return 256
		case "HS384":
			return 384
		case "HS512":
			return 512
		}
		return 0
	case "OKP":
		switch kf.Crv {
		case "Ed25519":
			return 256
		case "Ed448":
			return 456
		case "X25519":
			return 256
		case "X448":
			return 448
		}
		return 0
	default:
		return 0
	}
}

// decodeBase64URL decodes a base64url-encoded string.
func decodeBase64URL(s string) ([]byte, error) {
	// base64.RawURLEncoding ignores padding
	return base64.RawURLEncoding.DecodeString(s)
}
