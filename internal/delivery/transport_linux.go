// Package delivery handles only closed-vocabulary, explicitly approved notices.
package delivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type Destination struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Channel    string `json:"channel"`
	Recipient  string `json:"recipient"`
	Audience   string `json:"audience"`
	Kind       string `json:"kind"`
	Revision   string `json:"revision"`
	Approval   string `json:"approval_file"`
	Credential string `json:"credential_file"`
	Review     string `json:"review_file,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	SlackPin   string `json:"slack_url_sha256,omitempty"`
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	Username   string `json:"username,omitempty"`
}

type Payload struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
	Link    string `json:"link"`
}

func (p Payload) text() string {
	if p.Link == "" {
		return "Capacity v1 · " + p.Summary
	}
	return "Capacity v1 · " + p.Summary + " · " + p.Link
}
func (d Destination) pin(site string) string { d.Enabled = false; return notify.Hash([]any{site, d}) }

var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var slack = regexp.MustCompile("^https://hooks[.]slack[.]com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")

func safeURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && len(raw) <= 512 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && u.String() == raw && !strings.ContainsAny(raw, "<>|\\\r\n ")
}
func mailbox(s string) bool {
	a, e := mail.ParseAddress(s)
	return e == nil && a.Address == s && len(s) <= 254 && !strings.ContainsAny(s, "\r\n<>")
}
func (d Destination) valid() bool {
	if !notify.Identifier(d.ID) || !notify.Identifier(d.Recipient) || !notify.Identifier(d.Audience) || !digest.MatchString(d.Revision) || !filepath.IsAbs(d.Approval) || !filepath.IsAbs(d.Credential) || d.Approval == d.Credential {
		return false
	}
	switch d.Kind {
	case "incident":
		if !filepath.IsAbs(d.Review) {
			return false
		}
	case "report":
	default:
		return false
	}
	switch d.Channel {
	case "slack":
		return digest.MatchString(d.SlackPin) && d.Endpoint == ""
	case "webhook":
		return safeURL(d.Endpoint)
	case "email":
		host, port, err := net.SplitHostPort(d.Endpoint)
		return err == nil && host != "" && port == "465" && mailbox(d.From) && mailbox(d.To) && d.Username != "" && !strings.ContainsAny(d.Username, "\x00\r\n")
	}
	return false
}

func (d Destination) secret(pin string) (string, bool) {
	raw, e := securefiles.Read(d.Approval, 128)
	if e != nil || strings.TrimSpace(string(raw)) != pin {
		return "", false
	}
	raw, e = securefiles.Read(d.Credential, 4096)
	s := strings.TrimSuffix(string(raw), "\n")
	if e != nil || s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return "", false
	}
	if d.Channel == "slack" && (!slack.MatchString(s) || fmt.Sprintf("%x", sha256.Sum256([]byte(s))) != d.SlackPin) {
		return "", false
	}
	return s, true
}

type outcome struct {
	state, reason string
	delay         int
}

func reject() outcome         { return outcome{"failed", "rejected", 0} }
func uncertain() outcome      { return outcome{"unknown", "receipt_unknown", 0} }
func accepted() outcome       { return outcome{"accepted", "acknowledged", 0} }
func retry(delay int) outcome { return outcome{"pending", "retry", delay} }
func (d Destination) send(ctx context.Context, key, secret string, p Payload) outcome {
	if d.Channel == "email" {
		return d.email(ctx, key, secret, p)
	}
	target := d.Endpoint
	b, _ := json.Marshal(p)
	if d.Channel == "slack" {
		target = secret
		b, _ = json.Marshal(map[string]string{"text": p.text()})
	}
	req, e := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(b))
	if e != nil {
		return reject()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	if d.Channel == "webhook" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	// One new connection, no proxy, no redirect, no implicit POST replay.
	req.GetBody = nil
	client := http.Client{Timeout: 7 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		var op *net.OpError
		if errors.As(e, &op) && op.Op == "dial" {
			return retry(30)
		}
		return uncertain()
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		delay := 60
		if v := res.Header.Get("Retry-After"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				delay = n
			} else if t, err := http.ParseTime(v); err == nil {
				delay = int(time.Until(t)/time.Second) + 1
			} else {
				return reject()
			}
		}
		if delay > 3600 || delay < 0 {
			return reject()
		}
		return outcome{"pending", "rate_limited", max(delay, 1)}
	}
	if res.StatusCode >= 500 || res.StatusCode == 408 {
		return uncertain()
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return reject()
	}
	if d.Channel == "slack" {
		raw, err := io.ReadAll(io.LimitReader(res.Body, 32))
		if err != nil || strings.TrimSpace(string(raw)) != "ok" {
			return uncertain()
		}
	}
	return accepted()
}
func (d Destination) email(ctx context.Context, key, password string, p Payload) outcome {
	host, _, _ := net.SplitHostPort(d.Endpoint)
	dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}}
	conn, err := dialer.DialContext(ctx, "tcp", d.Endpoint)
	if err != nil {
		return retry(30)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	classify := func(err error, submitted bool) outcome {
		var code *textproto.Error
		if errors.As(err, &code) {
			if code.Code >= 400 && code.Code < 500 {
				return retry(60)
			}
			return reject()
		}
		if submitted {
			return uncertain()
		}
		return retry(30)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return classify(err, false)
	}
	if err = client.Auth(smtp.PlainAuth("", d.Username, password, host)); err != nil {
		return classify(err, false)
	}
	if err = client.Mail(d.From); err != nil {
		return classify(err, false)
	}
	if err = client.Rcpt(d.To); err != nil {
		return classify(err, false)
	}
	w, err := client.Data()
	if err != nil {
		return classify(err, false)
	}
	domain := d.From[strings.LastIndex(d.From, "@")+1:]
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: Capacity %s\r\nMessage-ID: <%s@%s>\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", d.From, d.To, p.Kind, key, domain, time.Now().UTC().Format(time.RFC1123Z), p.text())
	if err != nil {
		return uncertain()
	}
	if err = w.Close(); err != nil {
		return classify(err, true)
	}
	return accepted()
}
