package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"cap/solver"
)

type SpurData struct {
	InfraType     string   `json:"infra_type"`
	DeviceCount   string   `json:"device_count"`
	ObservedRisks string   `json:"observed_risks"`
	Org           string   `json:"org"`
	AnonStatus    string   `json:"anon_status"`
	Providers     []string `json:"providers"`
}

func setupClient(proxyURL string) *http.Client {
	transport := &http.Transport{}
	if proxyURL != "" {
		u, _ := url.Parse(proxyURL)
		transport.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: transport}
}

func main() {
	proxy := flag.String("proxy", "", "proxy URL")
	ip := flag.String("ip", "217.174.245.249", "IP to query")
	flag.Parse()

	userAgent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"

	// Get session cookie through captcha solver
	sessionToken, err := solver.GetSessionCookie(*proxy, *ip, userAgent)
	if err != nil {
		fmt.Println("failed to get session:", err)
		os.Exit(1)
	}

	client := setupClient(*proxy)

	req, _ := http.NewRequest("GET", "https://spur.us/context/"+*ip, nil)
	req.Header.Set("user-agent", userAgent)
	req.AddCookie(&http.Cookie{Name: "__session", Value: sessionToken})

	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("request failed:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	pageContent, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("read failed:", err)
		os.Exit(1)
	}
	html := string(pageContent)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		fmt.Println("parse failed:", err)
		os.Exit(1)
	}

	findValue := func(label string) string {
		result := "Unknown"
		doc.Find("dt").Each(func(_ int, s *goquery.Selection) {
			if strings.TrimSpace(s.Text()) == label {
				if nextElement := s.Next(); nextElement != nil {
					result = strings.TrimSpace(nextElement.Text())
				}
			}
		})
		return result
	}

	// Parse the three main cards by their label text
	infraType := "Unknown"
	deviceCount := "Unknown"
	anonStatus := "Unknown"

	doc.Find("div.mt-4 div.overflow-hidden").Each(func(_ int, card *goquery.Selection) {
		labelText := strings.ToLower(strings.TrimSpace(card.Find("p").First().Text()))
		titleText := strings.TrimSpace(card.Find("h1").First().Text())
		if titleText == "" {
			return
		}
		if strings.Contains(labelText, "infrastructure") {
			infraType = titleText
			return
		}
		if strings.Contains(labelText, "devices count") {
			deviceCount = titleText
			return
		}
		// Default to anon status if not infra or device count
		anonStatus = titleText
	})

	// Extract proxy providers using regex
	proxyRegex := regexp.MustCompile(`\b[A-Z][A-Z0-9]+_PROXY\b`)
	proxyMatches := proxyRegex.FindAllString(html, -1)
	uniqueProviders := map[string]struct{}{}
	for _, match := range proxyMatches {
		uniqueProviders[match] = struct{}{}
	}
	providers := make([]string, 0, len(uniqueProviders))
	for provider := range uniqueProviders {
		providers = append(providers, provider)
	}
	sort.Strings(providers)

	data := SpurData{
		InfraType:     infraType,
		DeviceCount:   deviceCount,
		ObservedRisks: findValue("Observed risks"),
		Org:           findValue("Registered to"),
		AnonStatus:    anonStatus,
		Providers:     providers,
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(data)
} 