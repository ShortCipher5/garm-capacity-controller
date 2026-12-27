// Command capacity-policy reviews declarative changes against a single writer.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

var invalid = errors.New("invalid options, credentials or document")

type reviewFile struct {
	Impact admission.Impact    `json:"impact"`
	Edit   admission.FleetEdit `json:"edit"`
	Diff   admission.FleetDiff `json:"diff"`
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	endpoint := flag.String("origin", "", "HTTPS dashboard origin")
	token := flag.String("token-file", "", "management token file")
	ca := flag.String("ca", "", "trusted root file")
	cert := flag.String("cert", "", "operator certificate file")
	key := flag.String("key", "", "operator key file")
	file := flag.String("file", "", "private JSON document or reviewed plan")
	scenario := flag.String("scenario", "", "private simulation input for diff only")
	previous := flag.String("before", "", "operation whose previous configuration to review")
	flag.Parse()
	if flag.NArg() != 1 {
		return errors.New("choose capabilities, export, status, validate, diff, dry-run, rollback or apply")
	}
	mode := flag.Arg(0)
	origin, e := url.Parse(*endpoint)
	if e != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery || origin.String() != *endpoint {
		return invalid
	}
	tls, e := securefiles.LoadTLS(securefiles.TLSFiles{CA: *ca, Certificate: *cert, Key: *key})
	if e != nil {
		return invalid
	}
	secret, e := securefiles.Read(*token, 256)
	if e != nil {
		return invalid
	}
	defer clear(secret)
	bearer := strings.TrimSpace(string(secret))
	if _, e = hex.DecodeString(bearer); e != nil || len(bearer) != 64 {
		return invalid
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tls}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(edit *admission.FleetEdit, out any) error {
		method := http.MethodGet
		var body io.Reader
		if edit != nil {
			method = http.MethodPost
			raw, err := json.Marshal(edit)
			if err != nil {
				return invalid
			}
			body = bytes.NewReader(raw)
		}
		path := "fleet-document"
		if mode == "capabilities" {
			path = "control-capabilities"
		}
		req, err := http.NewRequest(method, *endpoint+"/admin/api/v1/"+path, body)
		if err != nil {
			return invalid
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Origin", *endpoint)
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			return errors.New("writer unavailable. Read status before retrying")
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return fmt.Errorf("writer returned %d. Check authority, revision and document, then inspect status", r.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20+1))
		if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, out) != nil {
			return errors.New("incomplete response. Inspect status for the original operation")
		}
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	if mode != "dry-run" && mode != "rollback" {
		enc.SetIndent("", "  ")
	}
	enc.SetEscapeHTML(false)
	if mode == "capabilities" {
		var v adminview.Catalogue
		if err := call(nil, &v); err != nil {
			return err
		}
		now := time.Now()
		if v.Version != 1 || v.Role != "fleet_operator" || v.Generation == 0 || v.Site == "" || len(v.Items) == 0 || v.At.After(now) || !now.Before(v.Until) {
			return errors.New("unknown or expired capability catalogue")
		}
		return enc.Encode(v)
	}
	var plan reviewFile
	if *scenario != "" {
		if mode != "diff" {
			return invalid
		}
		raw, err := securefiles.Read(*scenario, 128<<10)
		sc := new(admission.Scenario)
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), sc) != nil {
			return invalid
		}
		plan.Edit.Scenario = sc
	}
	if mode == "apply" {
		raw, e := securefiles.Read(*file, 2<<20)
		if e != nil || gatewayrpc.Decode(bytes.NewReader(raw), &plan) != nil || plan.Edit.Review == "" || plan.Edit.Review != plan.Diff.Review || *previous != "" {
			return invalid
		}
		if plan.Edit.Document != "" {
			return invalid
		}
		if plan.Edit.Previous == "" {
			normalized, e := json.Marshal(plan.Diff.After)
			if e != nil {
				return invalid
			}
			plan.Edit.Document = string(normalized)
		}
	} else {
		var v admission.FleetExport
		if err := call(nil, &v); err != nil {
			return err
		}
		switch mode {
		case "export":
			return enc.Encode(v.Current)
		case "status":
			return enc.Encode(v)
		case "rollback":
			if *previous == "" || *file != "" {
				return invalid
			}
			plan.Edit.Previous = *previous
		case "validate", "diff", "dry-run":
			if *previous != "" {
				return invalid
			}
			raw, e := securefiles.Read(*file, 440<<10)
			if e != nil {
				return invalid
			}
			plan.Edit.Document = string(raw)
		default:
			return invalid
		}
		id := make([]byte, 32)
		if _, e = rand.Read(id); e != nil {
			return invalid
		}
		plan.Edit.Site = v.Site
		plan.Edit.Generation = v.Generation
		plan.Edit.Revision = v.Revision
		plan.Edit.Operation = hex.EncodeToString(id)
	}
	var reply struct {
		Impact    admission.Impact    `json:"impact"`
		Diff      admission.FleetDiff `json:"diff"`
		Operation string              `json:"operation"`
		Committed bool                `json:"committed"`
	}
	if mode == "apply" {
		// Never accept an edited presentation of a review. Verify against a
		// fresh writer dry run before submitting the saved envelope unchanged.
		check := plan.Edit
		check.Review = ""
		if e := call(&check, &reply); e != nil {
			return e
		}
		a, _ := json.Marshal(reply.Diff)
		b, _ := json.Marshal(plan.Diff)
		left, _ := json.Marshal(reply.Impact)
		right, _ := json.Marshal(plan.Impact)
		if !bytes.Equal(left, right) || !bytes.Equal(a, b) || reply.Operation != check.Operation || reply.Committed {
			return errors.New("review no longer matches")
		}
	}
	if err := call(&plan.Edit, &reply); err != nil {
		return err
	}
	if reply.Operation != plan.Edit.Operation || reply.Committed != (mode == "apply") || reply.Diff.Review == "" {
		return errors.New("outcome unknown. Inspect status")
	}
	switch mode {
	case "apply":
		return enc.Encode(map[string]any{"operation": reply.Operation, "committed": true, "changes": reply.Diff.Changes})
	case "validate":
		return enc.Encode(map[string]any{"valid": true, "changes": reply.Diff.Changes})
	case "diff":
		return enc.Encode(map[string]any{"diff": reply.Diff, "impact": reply.Impact})
	}
	plan.Edit.Document = ""
	plan.Edit.Review = reply.Diff.Review
	plan.Edit.Impact = reply.Diff.Impact
	plan.Impact = reply.Impact
	plan.Diff = reply.Diff
	return enc.Encode(plan)
}
