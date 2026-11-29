// garm-repo-webhook-check runs in the GitHub App owner's environment. It does
// not change GitHub configuration and never gives the controller the App JWT.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const githubAPI = "https://api.github.com"
const apiVersion = "2022-11-28"
const responseLimit = 1 << 20

type deliveryTarget struct{ ID, Installation, Repository int64 }
type verification struct {
	GitHubDeliveryID        int64      `json:"github_delivery_id,omitempty"`
	GitHubDeliveredAt       *time.Time `json:"github_delivered_at,omitempty"`
	AppID                   int64      `json:"app_id"`
	WorkflowJobSubscribed   bool       `json:"workflow_job_subscribed"`
	EndpointMatches         bool       `json:"endpoint_matches"`
	JSONContent             bool       `json:"json_content"`
	TLSVerificationEnabled  bool       `json:"tls_verification_enabled"`
	SecretVerified          bool       `json:"secret_verified"`
	RunnerExecutionVerified bool       `json:"runner_execution_verified"`
}

func main() {
	if code := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, githubAPI, http.DefaultTransport); code != 0 {
		os.Exit(code)
	}
}

func run(args []string, in io.Reader, out, errOut io.Writer, base string, rt http.RoundTripper) int {
	flags := flag.NewFlagSet("garm-repo-webhook-check", flag.ContinueOnError)
	flags.SetOutput(errOut)
	appID := flags.Int64("app-id", 0, "exact numeric GitHub App ID")
	hook := flags.String("webhook-url", "", "exact public HTTPS App webhook endpoint")
	deliveryID := flags.Int64("delivery-id", 0, "verify an exact recent workflow_job delivery (optional)")
	installationID := flags.Int64("installation-id", 0, "numeric GitHub App installation ID for delivery check")
	repoID := flags.Int64("repository-id", 0, "immutable GitHub repository ID for delivery check")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *appID < 1 || !validHookURL(*hook) || flags.NArg() != 0 {
		fmt.Fprintln(errOut, "Give -app-id and -webhook-url, and send a short-lived GitHub App JWT on stdin.")
		return 2
	}
	target := deliveryTarget{*deliveryID, *installationID, *repoID}
	if target != (deliveryTarget{}) && (target.ID < 1 || target.Installation < 1 || target.Repository < 1) {
		fmt.Fprintln(errOut, "For delivery verification provide -delivery-id, -installation-id, and -repository-id together.")
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(in, 8193))
	jwt := string(bytes.TrimSpace(raw))
	if err != nil || len(raw) > 8192 || !validJWTShape(jwt) {
		fmt.Fprintln(errOut, "Expected a short-lived GitHub App JWT on stdin.")
		return 2
	}
	client := &http.Client{Transport: rt, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	v, err := check(ctx, client, base, jwt, *appID, *hook, target, time.Now())
	if err != nil {
		fmt.Fprintln(errOut, err.Error())
		return 1
	}
	if e := json.NewEncoder(out).Encode(v); e != nil {
		return 1
	}
	return 0
}

func validJWTShape(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validHookURL(raw string) bool {
	if len(raw) > 2048 || raw == "" || strings.ContainsAny(raw, "#?\\\t\r\n ") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}

func check(ctx context.Context, c *http.Client, base, jwt string, appID int64, hook string, target deliveryTarget, now time.Time) (verification, error) {
	var v verification
	get := func(path string, dst any) error {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if e != nil {
			return errors.New("could not build GitHub request")
		}
		req.Header.Set("Authorization", "Bearer "+jwt)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		resp, e := c.Do(req)
		if e != nil {
			return errors.New("GitHub request failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GitHub %s check returned HTTP %d", path, resp.StatusCode)
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
		if e != nil || len(b) > responseLimit || json.Unmarshal(b, dst) != nil {
			return errors.New("GitHub returned invalid or oversized check data")
		}
		return nil
	}
	var app struct {
		ID     int64    `json:"id"`
		Events []string `json:"events"`
	}
	if e := get("/app", &app); e != nil {
		return v, e
	}
	if app.ID != appID {
		return v, errors.New("JWT belongs to a different GitHub App")
	}
	if !slices.Contains(app.Events, "workflow_job") {
		return v, errors.New("GitHub App is not subscribed to workflow_job")
	}
	var cfg struct {
		URL         string `json:"url"`
		ContentType string `json:"content_type"`
		InsecureSSL string `json:"insecure_ssl"`
	}
	if e := get("/app/hook/config", &cfg); e != nil {
		return v, e
	}
	if cfg.URL != hook {
		return v, errors.New("GitHub App webhook URL differs from the expected endpoint")
	}
	if cfg.ContentType != "json" || cfg.InsecureSSL != "0" {
		return v, errors.New("GitHub App webhook must send JSON with TLS verification enabled")
	}
	v = verification{AppID: appID, WorkflowJobSubscribed: true, EndpointMatches: true, JSONContent: true, TLSVerificationEnabled: true}
	if target.ID != 0 {
		// Never expose or retain payloads or headers, and never ask GitHub to replay.
		var d struct {
			ID           int64     `json:"id"`
			Installation int64     `json:"installation_id"`
			Repository   int64     `json:"repository_id"`
			Event        string    `json:"event"`
			URL          string    `json:"url"`
			StatusCode   int       `json:"status_code"`
			At           time.Time `json:"delivered_at"`
		}
		if e := get("/app/hook/deliveries/"+strconv.FormatInt(target.ID, 10), &d); e != nil {
			return verification{}, e
		}
		if d.ID != target.ID || d.Installation != target.Installation || d.Repository != target.Repository || d.Event != "workflow_job" || d.URL != hook || d.StatusCode < 200 || d.StatusCode >= 300 || d.At.After(now) || d.At.Before(now.Add(-15*time.Minute)) {
			return verification{}, errors.New("no recent successful workflow_job delivery matches the exact App installation, repository and endpoint")
		}
		v.GitHubDeliveryID, v.GitHubDeliveredAt = d.ID, &d.At
	}
	return v, nil
}
