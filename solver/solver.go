package solver

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type pluginData struct {
	PID   string `json:"pid"`
	V     int    `json:"v"`
	Start string `json:"start"`
	Data  string `json:"data"`
	End   string `json:"end"`
}

type reqPayload struct {
	B string       `json:"b"`
	H []pluginData `json:"h"`
}

const (
	VERSION    = "0.0.23"
	TYPE       = "js"
	TOKEN      = "7nTBDUDSyXyhVNjqo9kFZT7mE8JqEZIvfhz8zM0n6s7FizVNIrA3lRsSyA21lL3sfJcvOpHuTL39Gm6mJaUF4YBbVrIg2db4JiKeDVu4iYrikxFCZecpzJ5cvThNsdNEwhGoX1U53WWU67Mvtv9llbyjQAFCzLdLGxUxaSXjmJTjx9zXtoEvUPtgxPfVAuOBqkhbXzAUpbQNL1k74UUfUg8rHtjGY8LjJEgOm8Z4dSL5gwC9H6fY8FgZmUh2pqgPdBShvHz6hKscxJBLCcm6KGWWN2oDS40t1k5w8bezuvX3weTFRCbR1T1P9mniR1lLvSNX75IeNUeqO9Ji60QoefFeSQulZWbuA1tBIlHEC77WICUrACuWJFRaADWaqMOkYB7jCIXo1EAnu0dUB9p7Oao7TMDu74HT0qYfljRVe"
	SESSION_ID = "0198bc5c-ae4a-754c-ac80-605fa58c7aef"
	MCL_BASE   = "https://mcl.spur.us"
	SPUR_BASE  = "https://spur.us"
)

func nowISO() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func genHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func makePluginData(pid string, v int, data any) pluginData {
	ts1 := nowISO()
	ts2 := nowISO()
	dataJson, _ := json.Marshal(data)
	return pluginData{PID: pid, V: v, Start: ts1, Data: string(dataJson), End: ts2}
}

func newClient(proxy string) *http.Client {
	transport := &http.Transport{}
	if proxy != "" {
		proxyUrl, _ := url.Parse(proxy)
		transport.Proxy = http.ProxyURL(proxyUrl)
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}

func fetchAssessment(client *http.Client, ua string) (string, error) {
	browserInfo := map[string]any{
		"loc": SPUR_BASE + "/captcha?redirect=%2Fcontext%2F217.174.245.249",
		"host": "spur.us",
		"ref": "",
		"lang": []string{"en-GB", "en"},
		"ua": ua,
		"cpu": 8,
		"lt": 0,
		"tz": "UTC",
		"time": map[string]int{"redr": 0, "dns": 0, "tcp": 0, "ssl": 0, "resp": 0, "ftch": 0, "rqst": 0, "strt": 0, "drtn": 0},
		"sess": genHex(40),
		"rid": genHex(40),
		"rte": "Cannot read properties of null (reading 'rte')",
	}

	pluginHistory := []pluginData{
		makePluginData("p/bi", 1, browserInfo),
		makePluginData("p/dr", 1, map[string]any{"ok": false}),
		makePluginData("p/ws", 1, map[string]any{"ok": false}),
		makePluginData("p/wgl", 1, map[string]any{"ec": 0, "r": "null", "umv": "null", "umr": "null"}),
		makePluginData("p/v", 1, map[string]any{"ok": true, "version": VERSION}),
		makePluginData("p/win", 1, map[string]any{"webd": false, "cprop": false, "plen": 0, "tch": false, "ptr": false, "idb": false, "outW": 0, "outH": 0, "sw": 0, "sh": 0}),
	}

	params := url.Values{}
	params.Set("v", VERSION)
	params.Set("t", TYPE)
	params.Set("s", SESSION_ID)
	apiUrl := MCL_BASE + "/r/bundle?" + params.Encode()

	reqData := reqPayload{B: "", H: pluginHistory}
	jsonBody, _ := json.Marshal(reqData)

	req, _ := http.NewRequest("POST", apiUrl, bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Mcl-Tk", TOKEN)
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var result map[string]any
	_ = json.Unmarshal(body, &result)
	if assessment, ok := result["data"].(string); ok && strings.Count(assessment, ".") >= 4 {
		return assessment, nil
	}
	return "", fmt.Errorf("no assessment in response: %s", string(body))
}

func submitCaptcha(client *http.Client, assessment, redirectPath, ua string) (*http.Response, error) {
	apiUrl := SPUR_BASE + "/api/validate-captcha"
	reqHeaders := map[string]string{
		"accept": "*/*",
		"accept-language": "en-GB,en;q=0.9",
		"cache-control": "no-cache",
		"content-type": "application/json",
		"dnt": "1",
		"origin": SPUR_BASE,
		"pragma": "no-cache",
		"priority": "u=1, i",
		"referer": SPUR_BASE + "/captcha?redirect=" + url.QueryEscape(redirectPath),
		"sec-ch-ua": "\"Not;A=Brand\";v=\"99\", \"Google Chrome\";v=\"139\", \"Chromium\";v=\"139\"",
		"sec-ch-ua-mobile": "?0",
		"sec-ch-ua-platform": "\"Windows\"",
		"sec-fetch-dest": "empty",
		"sec-fetch-mode": "cors",
		"sec-fetch-site": "same-origin",
		"user-agent": ua,
	}
	reqData := map[string]any{"assessment": assessment, "redirect": redirectPath}
	jsonBody, _ := json.Marshal(reqData)

	req, _ := http.NewRequest("POST", apiUrl, bytes.NewReader(jsonBody))
	for k, v := range reqHeaders {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

// GetSessionCookie obtains a __session cookie for the given IP using optional proxy and UA.
func GetSessionCookie(proxy string, ip string, userAgent string) (string, error) {
	client := newClient(proxy)
	assessment, err := fetchAssessment(client, userAgent)
	if err != nil {
		return "", err
	}
	resp, err := submitCaptcha(client, assessment, "/context/"+ip, userAgent)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	for _, cookie := range resp.Cookies() {
		if cookie.Name == "__session" {
			return cookie.Value, nil
		}
	}
	return "", fmt.Errorf("__session cookie not found")
} 