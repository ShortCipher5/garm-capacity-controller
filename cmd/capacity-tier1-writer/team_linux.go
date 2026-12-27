package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/delivery"
	"mime"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Authenticated control endpoints use an exact verified client identity.
// The operator additionally needs the separate management bearer. A team
// credential never substitutes for either existing dashboard credential.
type controlAccess struct {
	inputs     func() admission.TeamInputs
	srv        *tier1writer.Server
	generation uint64
	operator   string
	writeHash  [32]byte
	current    func(context.Context) bool
	slots      chan struct{}
}
type controlAction func(http.ResponseWriter, *http.Request, string)

func (a *controlAccess) protect(path string, delegated bool, action controlAction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != path || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(403)
			return
		}
		cert := r.TLS.PeerCertificates[0]
		now := time.Now()
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			w.WriteHeader(403)
			return
		}
		for _, chain := range r.TLS.VerifiedChains {
			if len(chain) == 0 || !chain[0].Equal(cert) {
				w.WriteHeader(403)
				return
			}
		}
		leaf := tier1writer.LeafFingerprint(cert)
		values := r.Header.Values("Authorization")
		if leaf == a.operator {
			sum := sha256.Sum256([]byte(r.Header.Get("Authorization")))
			if len(values) != 1 || subtle.ConstantTimeCompare(a.writeHash[:], sum[:]) != 1 {
				w.WriteHeader(403)
				return
			}
		} else if !delegated || len(values) != 0 || leaf == "" {
			w.WriteHeader(403)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
			w.WriteHeader(403)
			return
		}
		if r.Method == http.MethodPost {
			origin := r.Header.Values("Origin")
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if len(origin) != 1 || origin[0] != "https://"+r.Host || err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
				w.WriteHeader(403)
				return
			}
		} else if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		select {
		case a.slots <- struct{}{}:
			defer func() { <-a.slots }()
		default:
			w.WriteHeader(503)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if !a.current(ctx) {
			w.WriteHeader(503)
			return
		}
		action(w, r.WithContext(ctx), leaf)
	}
}

const teamPath = "/admin/api/v1/team"

func (a *controlAccess) team(w http.ResponseWriter, r *http.Request, leaf string) {
	store := a.srv.Store()
	if r.Method == http.MethodGet {
		v, err := store.TeamRead(r.Context(), a.generation, leaf, a.srv.TeamRoutes(), a.inputs())
		if err != nil {
			w.WriteHeader(403)
			return
		}
		b, err := json.Marshal(v)
		if err != nil || len(b) > 2<<20 || !store.TeamCurrent(r.Context(), v, leaf) {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write(b)
		return
	}
	var c admission.TeamChange
	if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 128<<10), &c) != nil || c.Generation != a.generation {
		w.WriteHeader(400)
		return
	}
	if c.Policy != nil {
		for _, g := range c.Policy.Grants {
			if g.PriorityCeiling > 0 && !validCeiling(r.TLS.PeerCertificates[0], c.Generation, g) {
				w.WriteHeader(403)
				return
			}
		}
	}
	review, e := store.TeamChange(r.Context(), leaf, c, a.srv.TeamRoutes(), a.inputs())
	if e != nil {
		w.WriteHeader(409)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"review": review, "operation": c.Operation, "committed": c.Review != ""})
}

const controlCapabilitiesPath = "/admin/api/v1/control-capabilities"

func (a *controlAccess) catalogue(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		ctx := r.Context()
		var team *admission.TeamView
		if leaf != a.operator {
			v, err := a.srv.Store().TeamRead(ctx, a.generation, leaf, a.srv.TeamRoutes())
			if err != nil {
				w.WriteHeader(403)
				return
			}
			team = &v
		}
		c, err := h.Capabilities(ctx, team, leaf == a.operator)
		for _, chain := range r.TLS.VerifiedChains {
			for _, cert := range chain {
				if cert.NotAfter.Before(c.Until) {
					c.Until = cert.NotAfter
				}
			}
		}
		if err != nil || c.Generation != a.generation || team != nil && !a.srv.Store().TeamCurrent(ctx, *team, leaf) || !a.current(ctx) || !time.Now().Before(c.Until) {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(c)
	}
}

const workerPath = "/admin/api/v1/worker-control"

func (a *controlAccess) workerControl(workers *adminview.Workers) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		if r.Method == http.MethodPost {
			var c adminview.WorkerChange
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &c) != nil || !a.current(r.Context()) || !workers.Change(c) {
				w.WriteHeader(409)
				return
			}
		}
		v := workers.View(true)
		if !a.current(r.Context()) {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const diagnosticPath = "/admin/api/v1/diagnostics"

func (a *controlAccess) diagnostics(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		result := map[string]any{"generation": a.generation}
		ctx := r.Context()
		if r.Method == http.MethodPost {
			var c adminview.DiagnosticCommand
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &c) != nil || c.Generation != a.generation {
				w.WriteHeader(400)
				return
			}
			switch c.Action {
			case "preview":
				v, e := h.PreviewDiagnostic(ctx, leaf, c)
				if e != nil {
					w.WriteHeader(409)
					return
				}
				result["preview"] = v
			case "export":
				if !a.current(ctx) {
					w.WriteHeader(403)
					return
				}
				b, e := h.ExportDiagnostic(ctx, leaf, c)
				if e != nil {
					w.WriteHeader(409)
					return
				}
				result["download"] = b
			default:
				w.WriteHeader(400)
				return
			}
		}
		encoded, e := json.Marshal(map[string]any{"view": result})
		if e != nil || !a.current(ctx) || ctx.Err() != nil {
			w.WriteHeader(403)
			return
		}
		for _, chain := range r.TLS.VerifiedChains {
			for _, cert := range chain {
				if !time.Now().Before(cert.NotAfter) {
					w.WriteHeader(403)
					return
				}
			}
		}
		_, _ = w.Write(encoded)
	}
}

func validCeiling(cert *x509.Certificate, generation uint64, g admission.TeamGrant) bool {
	algo := map[x509.PublicKeyAlgorithm]x509.SignatureAlgorithm{x509.Ed25519: x509.PureEd25519, x509.ECDSA: x509.ECDSAWithSHA256, x509.RSA: x509.SHA256WithRSA}[cert.PublicKeyAlgorithm]
	sig, e := hex.DecodeString(g.Signature)
	if e != nil || algo == 0 {
		return false
	}
	msg, e := json.Marshal([]any{"team-short-window/v1", tier1writer.LeafFingerprint(cert), generation, g.Leaf, g.Repository, g.Expires, g.PriorityCeiling})
	return e == nil && cert.CheckSignature(algo, msg, sig) == nil
}

const waitingPath = "/admin/api/v1/team-waiting"

func (a *controlAccess) waiting(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		ctx := r.Context()
		store := a.srv.Store()
		team, e := store.TeamRead(ctx, a.generation, leaf, a.srv.TeamRoutes())
		if e != nil || team.Role != "developer" && team.Role != "repository_admin" {
			w.WriteHeader(403)
			return
		}
		var result any
		if r.Method == http.MethodGet {
			result, e = h.Waiting(team.Scope)
		} else {
			var k adminview.JobSelection
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &k) != nil {
				w.WriteHeader(400)
				return
			}
			v := h.Diagnose(ctx, k, team.Scope)
			if v == nil {
				w.WriteHeader(404)
				return
			}
			result = v
		}
		raw, err := json.Marshal(result)
		if e != nil || err != nil || len(raw) > 1<<20 || !a.current(ctx) || !store.TeamCurrent(ctx, team, leaf) || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter) {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write(raw)
	}
}

const teamSearchPath = "/admin/api/v1/team-search"

func (a *controlAccess) teamSearch(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var q adminview.SearchQuery
		if r.Method != http.MethodPost || gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &q) != nil {
			w.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		store := a.srv.Store()
		team, e := store.TeamRead(ctx, a.generation, leaf, a.srv.TeamRoutes(), a.inputs())
		if e != nil || team.Role == "fleet_admin" {
			w.WriteHeader(403)
			return
		}
		result, e := h.Search(ctx, q, &team)
		raw, err := json.Marshal(result)
		if e != nil || err != nil || len(raw) > 1<<20 || !store.TeamCurrent(ctx, team, leaf) || !a.current(ctx) || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter) {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write(raw)
	}
}

const deliveryPath = "/admin/api/v1/delivery-control"

func (a *controlAccess) deliveryControl(box *delivery.Service) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		if r.Method == http.MethodPost {
			var review delivery.Review
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 2048), &review) != nil || !a.current(r.Context()) || !box.Review(review, leaf) {
				w.WriteHeader(409)
				return
			}
		}
		v := box.View()
		if !a.current(r.Context()) {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const workflowDetailPath = "/admin/api/v1/workflow-detail"

// Re-check the grant after projection and serialization so a revoked
// scope cannot return an in-flight report.
func (a *controlAccess) repositoryReport(project func(*http.Request, *admission.TeamView) (any, error)) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var team *admission.TeamView
		store := a.srv.Store()
		if leaf != a.operator {
			t, e := store.TeamRead(r.Context(), a.generation, leaf, a.srv.TeamRoutes(), a.inputs())
			if e != nil || t.Role != "developer" && t.Role != "repository_admin" {
				w.WriteHeader(403)
				return
			}
			team = &t
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		v, e := project(r, team)
		b, err := json.Marshal(v)
		if e != nil || err != nil || len(b) > 2<<20 || team != nil && !store.TeamCurrent(r.Context(), *team, leaf) || !a.current(r.Context()) || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter) {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write(b)
	}
}
func (a *controlAccess) workflowDetail(h *adminview.Handler) controlAction {
	return a.repositoryReport(func(r *http.Request, team *admission.TeamView) (any, error) {
		var q adminview.WorkflowQuery
		if r.Method == http.MethodPost && gatewayrpc.Decode(r.Body, &q) != nil {
			return nil, admission.ErrDenied
		}
		return h.WorkflowDetail(r.Context(), q, team)
	})
}

const budgetPath = "/admin/api/v1/budget-settings"
const chargebackPath = "/admin/api/v1/chargeback"

func (a *controlAccess) budgets(w http.ResponseWriter, r *http.Request, leaf string) {
	var edit *admission.BudgetEdit
	if r.Method == http.MethodPost {
		edit = new(admission.BudgetEdit)
		if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 128<<10), edit) != nil {
			w.WriteHeader(400)
			return
		}
	}
	v, e := a.srv.Store().BudgetSettings(r.Context(), a.generation, leaf, edit)
	if e != nil || !a.current(r.Context()) {
		w.WriteHeader(409)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
}
func (a *controlAccess) chargeback() controlAction {
	return a.repositoryReport(func(r *http.Request, team *admission.TeamView) (any, error) {
		var q struct {
			Month string `json:"month"`
		}
		if r.Method == http.MethodPost && gatewayrpc.Decode(r.Body, &q) != nil {
			return nil, admission.ErrDenied
		}
		scope := ""
		if team != nil {
			scope = team.Scope
		}
		v, e := a.srv.Store().Chargeback(r.Context(), scope, q.Month)
		if team != nil && time.Unix(team.Expires, 0).Before(v.Until) {
			v.Until = time.Unix(team.Expires, 0).UTC()
		}
		return v, e
	})
}

const summaryPath = "/admin/api/v1/summaries"

func (a *controlAccess) summaries(h *adminview.Handler) controlAction {
	return a.repositoryReport(func(r *http.Request, team *admission.TeamView) (any, error) {
		var q struct{}
		if r.Method == http.MethodPost && gatewayrpc.Decode(r.Body, &q) != nil {
			return nil, admission.ErrDenied
		}
		return h.Periods(r.Context(), team)
	})
}

const retentionPath = "/admin/api/v1/retention"

func (a *controlAccess) retention(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var edit *admission.RetentionCommand
		if r.Method == http.MethodPost {
			edit = new(admission.RetentionCommand)
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 8192), edit) != nil {
				w.WriteHeader(400)
				return
			}
		}
		v, e := a.srv.Store().Retention(r.Context(), a.generation, leaf, edit)
		inventory := h.HistoryOwners(r.Context())
		if e != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v, "owners": inventory})
	}
}
