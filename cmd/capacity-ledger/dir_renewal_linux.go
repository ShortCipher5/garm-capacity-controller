//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/certhealth"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

type renewalConfig struct {
	Reboot                            *admission.RebootInput                       `json:"reboot,omitempty"`
	PostTerminal                      *admission.ProspectivePilotProof             `json:"post_terminal,omitempty"`
	PostTerminalValidThrough          *time.Time                                   `json:"post_terminal_valid_through,omitempty"`
	PostTerminalManagedEvidenceSHA256 string                                       `json:"post_terminal_managed_evidence_sha256,omitempty"`
	PostTerminalRoleRoster            map[string]string                            `json:"post_terminal_role_roster,omitempty"`
	PostTerminalRoleSources           []admission.PostTerminalRoleSource           `json:"post_terminal_role_sources,omitempty"`
	PostTerminalHeldGateway           *heldGatewayConfig                           `json:"post_terminal_held_gateway,omitempty"`
	PostTerminalTrustAnchors          []admission.PostTerminalTrustAnchor          `json:"post_terminal_trust_anchors,omitempty"`
	PostTerminalGitHubTransport       []admission.PostTerminalGitHubTransportInput `json:"post_terminal_github_transport,omitempty"`
	PostTerminalPublicWebhook         *admission.PublicWebhookChainInput           `json:"post_terminal_public_webhook,omitempty"`
	Certificates                      []admission.RenewalCertificate               `json:"certificates"`
	Recipe                            dormantBirthGroupConfig                      `json:"recipe"`
	// Exact private snapshots returned by each independently managed role.
	Files map[string]roleFiles `json:"installed_files"`
}

func privateJSON(path string, target any) bool { return privateJSONBound(path, target, 1<<20) }

func privateJSONBound(path string, target any, limit int64) bool {
	b, err := securefiles.Read(path, limit)
	if err != nil {
		return false
	}
	if limit > 1<<20 {
		return gatewayrpc.DecodePrivateEvidence(bytes.NewReader(b), target, limit) == nil
	}
	return gatewayrpc.Decode(bytes.NewReader(b), target) == nil
}

func renewalHash(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (c renewalConfig) request() (admission.DIRRenewalRequest, error) {
	req := admission.DIRRenewalRequest{Reboot: c.Reboot, PostTerminal: c.PostTerminal, PostTerminalValidThrough: c.PostTerminalValidThrough, PostTerminalManagedEvidenceSHA256: c.PostTerminalManagedEvidenceSHA256, PostTerminalRoleRoster: c.PostTerminalRoleRoster, PostTerminalRoleSources: c.PostTerminalRoleSources, PostTerminalTrustAnchors: c.PostTerminalTrustAnchors, PostTerminalPublicWebhook: c.PostTerminalPublicWebhook, PostTerminalGitHubTransport: c.PostTerminalGitHubTransport, Certificates: c.Certificates, RecipeSHA: renewalHash(c.Recipe)}
	if c.PostTerminalHeldGateway != nil {
		if c.PostTerminal == nil || !c.verifyHeldGatewayPackage() {
			return req, admission.ErrRenewal
		}
		req.PostTerminalHeldGateway = &c.PostTerminalHeldGateway.Review
	}
	req.StockBinary = c.Recipe.StockGarm022SHA256
	req.Readers = map[string]admission.RenewalInventoryPin{}
	for _, l := range c.Recipe.Lanes {
		req.Readers[l.Commission.Scope.PoolID] = admission.RenewalInventoryPin{EndpointSHA: fmt.Sprintf("%x", sha256.Sum256([]byte(l.Inventory.Endpoint))), ServerSPKI: l.Inventory.ServerSPKI}
	}
	if len(c.Files) > 256 || len(c.Recipe.Lanes) != 2 {
		return req, admission.ErrRenewal
	}
	for _, role := range c.Certificates {
		if !c.hasRenewalRoleFiles(role.Role) {
			return req, admission.ErrRenewal
		}
	}
	if c.PostTerminalPublicWebhook != nil && c.PostTerminal == nil {
		return req, admission.ErrRenewal
	}
	if c.PostTerminal != nil {
		if len(c.PostTerminalTrustAnchors) != 1 {
			return req, admission.ErrRenewal
		}
		files := c.Files["external-trust/upstream-stock-ingress"]
		a := c.PostTerminalTrustAnchors[0]
		if files.Previous == "" || files.Installed == "" || files.Previous != a.PreviousConfig || files.Installed != a.InstalledConfig {
			return req, admission.ErrRenewal
		}
		if c.PostTerminalPublicWebhook != nil && c.Files[admission.PublicWebhookRenewalRole] != files {
			return req, admission.ErrRenewal
		}
	}
	if len(c.PostTerminalGitHubTransport) != 0 {
		if c.PostTerminal == nil || len(c.PostTerminalGitHubTransport) != 2 {
			return req, admission.ErrRenewal
		}
		for _, t := range c.PostTerminalGitHubTransport {
			pair, ok := c.Files[t.SnapshotAlias]
			if !ok || pair.Previous != t.PreviousConfig || pair.Installed != t.InstalledConfig {
				return req, admission.ErrRenewal
			}
		}
	}
	hashes := map[string][2]string{}
	for name, file := range c.Files {
		previous, e := securefiles.Read(file.Previous, 1<<20)
		raw, err := securefiles.Read(file.Installed, 1<<20)
		if e != nil || err != nil || name == "" || len(raw) == 0 || !json.Valid(raw) {
			return req, admission.ErrRenewal
		}
		if c.PostTerminal != nil {
			doc, e := roleDocument(previous, nil)
			if e != nil {
				return req, admission.ErrRenewal
			}
			if leaf, ok := sourceValue(doc, "/demand_garm/github/tls/certificate"); ok && leaf == "/etc/garm-dir-lane/github-client.pem" {
				found := false
				for _, t := range c.PostTerminalGitHubTransport {
					if t.PreviousConfig == file.Previous && t.InstalledConfig == file.Installed {
						found = true
					}
				}
				if !found {
					return req, admission.ErrRenewal
				}
			}
		}
		hashes[name] = [2]string{fmt.Sprintf("%x", sha256.Sum256(previous)), fmt.Sprintf("%x", sha256.Sum256(raw))}
	}
	if c.PostTerminal != nil && !c.verifyRoleSourceSnapshots(hashes) {
		return req, admission.ErrRenewal
	}

	req.InstallationSHA = renewalHash(hashes)
	return req, nil
}

func dirRenewal(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	f := flag.NewFlagSet("dir-renewal", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("source", "", "active ledger")
	id := f.String("identity-file", "", "independent identity")
	mode := f.String("mode", "", "draft, plan, apply, readback, post-terminal-{draft,plan,apply,continuation-plan,continuation-apply} or reboot-{preflight,draft,plan,fence,apply}")
	config := f.String("config", "", "private role and observation config")
	witness := f.String("witness", "", "signed current fence and empty queue")
	originalPlan := f.String("original-plan", "", "immutable original full plan for distinct post-terminal continuation only")
	recoveryAuthorization := f.String("recovery-authorization", "", "v3 signed exact original recovery graph authorization; final witness path must be absent at invocation")
	proposedRoster := f.String("proposed-roster", "", "read-only pre-floor process graph closure check against the immutable role snapshot")
	rehearsalRecipe := f.String("rehearsal-recipe", "", "optional separately approved original-role five-route rehearsal recipe; never successor proof")
	if f.Parse(args) != nil || f.NArg() != 0 || *source == "" || *id == "" ||
		!slices.Contains([]string{"draft", "plan", "apply", "readback", "reboot-preflight", "reboot-draft", "reboot-plan", "reboot-fence", "reboot-apply", "post-terminal-draft", "post-terminal-plan", "post-terminal-apply", "post-terminal-continuation-plan", "post-terminal-continuation-apply", "post-terminal-roster-preflight"}, *mode) ||
		(*mode == "apply" || *mode == "post-terminal-apply" || *mode == "post-terminal-continuation-apply" || *mode == "reboot-apply" || *mode == "reboot-fence") != (*witness != "") ||
		(*mode == "post-terminal-continuation-plan" || *mode == "post-terminal-continuation-apply") != (*originalPlan != "") ||
		(*mode == "readback") != (*config == "") || *recoveryAuthorization != "" && *mode != "post-terminal-continuation-apply" ||
		(*proposedRoster != "") != (*mode == "post-terminal-roster-preflight") ||
		*rehearsalRecipe != "" && *mode != "post-terminal-roster-preflight" {
		fmt.Fprintln(diagnostics, "invalid dir-renewal arguments, see --help")
		return 2
	}
	fail := func(step string) int {
		fmt.Fprintf(diagnostics, "DIR renewal stopped at %s. Keep intake fenced and inspect readback before retry.\n", step)
		return 1
	}
	store, err := admission.OpenActiveTier1UnactivatedSQLite(ctx, *source, *id)
	if err != nil {
		return fail("ledger or lineage")
	}
	defer store.Close()
	action, reboot := strings.CutPrefix(*mode, "reboot-")
	action, postTerminal := strings.CutPrefix(action, "post-terminal-")
	action, continuation := strings.CutPrefix(action, "continuation-")
	var original admission.DIRRenewalPlan
	if continuation && (!postTerminal || !privateJSONBound(*originalPlan, &original, admission.PostTerminalProofMaxBytes)) {
		return fail("immutable original plan")
	}
	if action != "readback" {
		var cfg renewalConfig
		limit := int64(1 << 20)
		if postTerminal {
			limit = admission.PostTerminalProofMaxBytes
		}
		if !privateJSONBound(*config, &cfg, limit) || reboot != (cfg.Reboot != nil) || postTerminal != (cfg.PostTerminal != nil) || postTerminal != (cfg.PostTerminalValidThrough != nil) {
			return fail("private configuration")
		}
		if action == "preflight" {
			v, e := store.RebootPreflight(ctx, *cfg.Reboot)
			if e != nil || json.NewEncoder(out).Encode(v) != nil || len(v.Refusals) > 0 {
				return fail("offline classification")
			}
			return 0
		}
		var draft map[string]any
		if action == "draft" {
			if postTerminal {
				return fail("post-terminal requires actual staged ingress and role configurations")
			}
			// Use the old files for both reads. Never emit an authorizable plan
			// before the operator has staged and reviewed the actual new files.
			draft = map[string]any{}
			for name, f := range cfg.Files {
				f.Installed = f.Previous
				cfg.Files[name] = f
			}
		}
		req, err := cfg.request()
		if err != nil {
			return fail("role configuration set")
		}
		req.PostTerminalIdentityFile = *id
		build := store.PlanDormantRenewal
		if postTerminal {
			build = store.PlanPostTerminalRenewal
		}
		if reboot {
			build = store.PlanReboot
			if action == "apply" {
				if receipt, e := store.ReadDormantRenewal(ctx); e == nil {
					var proof admission.DIRRenewalWitness
					p := receipt.Plan
					if p.Reboot == nil || renewalHash(req.Reboot) != p.Reboot.Input || req.RecipeSHA != p.RecipeSHA || req.InstallationSHA != p.InstallationSHA || !privateJSON(*witness, &proof) || renewalHash(proof) != renewalHash(receipt.Witness) || cfg.checkFiles(p, nil) != nil {
						return fail("conflicting replay")
					}
					return printRenewal(ctx, store, out, fail)
				}
			}
		}
		var plan admission.DIRRenewalPlan
		centralFloor := ""
		if continuation {
			pre, e := store.PlanPostTerminalContinuation(ctx, req, original)
			if e != nil {
				return fail("same immutable plan or central floor")
			}
			plan, centralFloor = pre.Plan, pre.CentralFloorSHA256
		} else {
			plan, err = build(ctx, req)
			if err != nil {
				return fail("dormant state, certificates or generation")
			}
		}
		// The current package is checked with the newly reviewed held evidence;
		// all host reviews, authorization and eventual receipt remain original.
		checkedPlan := plan
		if continuation {
			checkedPlan.PostTerminalHeldGateway = req.PostTerminalHeldGateway
		}
		if cfg.checkFiles(checkedPlan, draft) != nil {
			return fail("configuration pin or scope mismatch")
		}
		if cfg.Recipe.Controller != plan.Next.ControllerID {
			return fail("controller")
		}
		seen := map[string]bool{}
		for _, lane := range cfg.Recipe.Lanes {
			sc := lane.Commission.Scope
			b, ok := plan.Next.PendingBirthScope(sc.PoolID)
			if !ok || seen[sc.PoolID] || b.Scope != sc || b.CommissionerSPKI != lane.Commission.ServerSPKI || b.Authority.ProviderName != lane.Provider {
				return fail("prospective scope")
			}
			seen[sc.PoolID] = true
		}
		if action == "draft" {
			if json.NewEncoder(out).Encode(draft) != nil {
				return fail("private drafts")
			}
			return 0
		}
		reviews, err := hostReviews(plan)
		if err != nil {
			return fail("host reviews")
		}
		if action == "roster-preflight" {
			// Only candidate planning, with no published floor and no new
			// authority. Static closure catches the exact omitted processes;
			// never claim future successor TLS/journal evidence.
			var graph dirroster.Graph
			if !privateJSON(*proposedRoster, &graph) || !plan.ValidPostTerminalPreFloorRoster(graph) ||
				!cfg.staticOriginalRosterClosure(graph, plan) || !plan.PostTerminalPreFloorAbsent() {
				return fail("pre-floor exact process roster closure")
			}
			var rehearsal *admission.PostTerminalOriginalRehearsal
			if *rehearsalRecipe != "" {
				var old dormantBirthGroupConfig
				if !privateJSON(*rehearsalRecipe, &old) {
					return fail("original rehearsal recipe")
				}
				started := time.Now().UTC()
				rctx, cancel := context.WithDeadline(ctx, started.Add(30*time.Second))
				lanes, stock, step := observeDormantPair(rctx, old)
				cancel()
				if step != "" {
					return fail("original-role rehearsal: " + step)
				}
				v, e := plan.MeasurePostTerminalOriginalRehearsal(lanes, stock, started, time.Now().UTC())
				if e != nil {
					return fail("original-role pinned rehearsal")
				}
				rehearsal = &v
			}
			// A nil rehearsal explicitly means not observed. This command
			// cannot authorize a floor, a successor or a production release.
			if json.NewEncoder(out).Encode(struct {
				Version               string                                   `json:"version"`
				PlanSHA256            string                                   `json:"plan_sha256"`
				RosterSHA256          string                                   `json:"roster_sha256"`
				OriginalRoleRehearsal *admission.PostTerminalOriginalRehearsal `json:"original_role_rehearsal"`
			}{"post-terminal-prefloor-roster-check/v1", plan.Digest(), graph.Digest(), rehearsal}) != nil {
				return fail("read-only preflight output")
			}
			return 0
		}
		if action == "plan" {
			if continuation {
				if json.NewEncoder(out).Encode(struct {
					Reviews      map[string]hostReview    `json:"host_reviews"`
					Plan         admission.DIRRenewalPlan `json:"plan"`
					Digest       string                   `json:"plan_sha256"`
					CentralFloor string                   `json:"central_floor_sha256"`
				}{reviews, plan, plan.Digest(), centralFloor}) != nil {
					return fail("same-plan continuation preflight")
				}
				return 0
			}
			if json.NewEncoder(out).Encode(struct {
				Reviews map[string]hostReview    `json:"host_reviews"`
				Plan    admission.DIRRenewalPlan `json:"plan"`
				Digest  string                   `json:"plan_sha256"`
			}{reviews, plan, plan.Digest()}) != nil {
				return fail("plan output")
			}
			return 0
		}
		var proof admission.DIRRenewalWitness
		if action == "fence" {
			if !privateJSON(*witness, &proof) || store.FenceReboot(ctx, req, proof) != nil {
				return fail("durable fence")
			}
			v, e := store.RebootPreflight(ctx, *cfg.Reboot)
			if e != nil || v.Route != "fenced_installation" || json.NewEncoder(out).Encode(v) != nil {
				return fail("fence readback")
			}
			return 0
		}
		deadline := time.Now().Add(30 * time.Second)
		var recoveryAuth admission.PostTerminalRecoveryAuthorization
		var recoveryPreflight *admission.PostTerminalRecoveryPreflight
		var recovery *dirroster.Graph
		if *recoveryAuthorization != "" {
			if !privateJSONBound(*recoveryAuthorization, &recoveryAuth, admission.PostTerminalProofMaxBytes) ||
				recoveryAuth.Plan.Digest() != plan.Digest() || centralFloor != plan.Digest() {
				return fail("immutable v3 recovery authorization")
			}
			g, ok := recoveryAuth.Graph(time.Now().UTC())
			if !ok || g.ApplierAuthorizationPath != *recoveryAuthorization ||
				!cfg.checkRecoveryRoster(g, plan, *source, *id, *config, *originalPlan, *witness) {
				return fail("exact approved v3 recovery process graph")
			}
			if _, e := os.Lstat(*witness); !os.IsNotExist(e) {
				return fail("new v3 witness path required")
			}
			recovery = g
			started := time.Now().UTC()
			preCtx, cancel := context.WithDeadline(ctx, started.Add(30*time.Second))
			lanes, stock, step := observeDormantPairRecovery(preCtx, cfg.Recipe, recovery)
			cancel()
			if step != "" {
				return fail("read-only v3 preflight: " + step)
			}
			preflight, e := admission.MeasurePostTerminalRecoveryPreflight(recoveryAuth, lanes, stock, started, time.Now().UTC())
			if e != nil || json.NewEncoder(out).Encode(preflight) != nil {
				return fail("read-only complete five-route v3 preflight")
			}
			recoveryPreflight = &preflight
			// The original independent reviewer receives the native preflight
			// receipt and publishes a new final signed witness. Do not extend
			// either the preflight or final observation freshness interval.
			if e := waitNativeRecoveryWitness(ctx, *witness, preflight.Completed.Add(30*time.Second), recoveryAuth.Valid); e != nil {
				return fail("fresh v3 witness timeout, refused or expired authorization")
			}
			deadline = time.Now().Add(30 * time.Second)
		}
		apply := store.ApplyDormantRenewal
		if postTerminal {
			apply = store.ApplyPostTerminalRenewal
		}
		if continuation {
			apply = func(ctx context.Context, req admission.DIRRenewalRequest, w admission.DIRRenewalWitness, lanes []admission.DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
				return store.ApplyPostTerminalContinuation(ctx, req, original, w, lanes, stock)
			}
		}
		if reboot {
			apply = store.ApplyRebootRenewal
			if _, e := os.Lstat(*witness); !os.IsNotExist(e) {
				return fail("new post-barrier witness path required")
			}
			barrier, e := store.BeginReboot(ctx, req)
			if e != nil || json.NewEncoder(out).Encode(barrier) != nil {
				return fail("fresh barrier")
			}
			deadline = barrier.Began.Add(30 * time.Second)
			for {
				if _, e := os.Lstat(*witness); !os.IsNotExist(e) {
					break
				}
				if !time.Now().Before(deadline) {
					return fail("post-barrier evidence timeout")
				}
				select {
				case <-ctx.Done():
					return fail("interrupted")
				case <-time.After(100 * time.Millisecond):
				}
			}
			if !privateJSON(*witness, &proof) || proof.Post == nil || proof.Post.Barrier != barrier {
				return fail("post-barrier evidence")
			}
		} else if continuation && !privateJSONBound(*witness, &proof, admission.PostTerminalProofMaxBytes) || !continuation && !privateJSON(*witness, &proof) {
			return fail("witness")
		}
		if continuation != (proof.PostTerminalContinuation != nil) || plan.Authorize(proof) != nil {
			return fail("independent authorization")
		}
		if recovery != nil {
			witnessDeadline := time.Unix(proof.Observed, 0).Add(30 * time.Second)
			if witnessDeadline.Before(deadline) {
				deadline = witnessDeadline
			}
		}
		read, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		var reviewedRecovery *dirroster.Graph
		if proof.PostTerminalContinuation != nil {
			reviewedRecovery = proof.PostTerminalContinuation.Review.RecoveryRoster
		}
		if (reviewedRecovery != nil) != (recovery != nil) {
			return fail("v3 requires current native preflight")
		}
		if recovery != nil && (reviewedRecovery.Digest() != recovery.Digest() ||
			proof.PostTerminalContinuation.Review.Digest() != recoveryAuth.Review.Digest() ||
			proof.PostTerminalContinuation.Permit != recoveryAuth.Permit ||
			proof.PostTerminalContinuation.RecoveryPreflight.Digest() != recoveryPreflight.Digest()) {
			return fail("v3 final witness does not bind actual native preflight")
		}
		if recovery != nil && !cfg.checkRecoveryRoster(recovery, plan, *source, *id, *config, *originalPlan, *witness) {
			return fail("exact immutable roster continuation and process recipe")
		}
		lanes, stock, step := observeDormantPairRecovery(read, cfg.Recipe, recovery)
		if step != "" {
			return fail(step)
		}
		req, err = cfg.request()
		req.PostTerminalIdentityFile = *id
		if err != nil || req.InstallationSHA != plan.InstallationSHA || cfg.checkFiles(checkedPlan, nil) != nil {
			return fail("installation changed")
		}
		if err := apply(read, req, proof, lanes, stock); err != nil {
			return fail("atomic generation change")
		}
	}
	return printRenewal(ctx, store, out, fail)
}
func printRenewal(ctx context.Context, store *admission.SQLiteStore, out io.Writer, fail func(string) int) int {
	receipt, err := store.ReadDormantRenewal(ctx)
	if err != nil {
		return fail("authenticated readback")
	}
	act, auth, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return fail("authority readback")
	}
	if json.NewEncoder(out).Encode(struct {
		Digest    string                              `json:"receipt_sha256"`
		Receipt   admission.DIRRenewalReceipt         `json:"receipt"`
		Current   admission.Tier1WriterAuthorityState `json:"current"`
		Effective admission.Tier1ActivationSpec       `json:"effective"`
	}{receipt.Digest(), receipt, auth, act.Spec}) != nil {
		return fail("receipt output")
	}
	return 0
}

// A nonzero exit alerts the timer even when one missing file would otherwise
// hide the expiry of an unrelated service. Do not log keys, subjects or paths.
func tlsExpiry(args []string, out, diag io.Writer) int {
	f := flag.NewFlagSet("tls-expiry", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "role to public PEM path map")
	within := f.Duration("warn-before", 30*24*time.Hour, "renewal warning period")
	signed := f.Bool("signed", false, "publish a signed certificate inventory")
	if f.Parse(args) != nil || f.NArg() != 0 || *within <= 0 {
		return 2
	}
	if *signed {
		var producer certhealth.Producer
		if !privateJSON(*path, &producer) {
			fmt.Fprintln(diag, "invalid certificate health inventory")
			return 2
		}
		warnings, err := producer.Publish(time.Now().UTC(), *within)
		if err != nil {
			fmt.Fprintln(diag, "certificate report could not be published")
			return 2
		}
		if len(warnings) > 0 {
			if json.NewEncoder(out).Encode(warnings) != nil {
				return 2
			}
			return 1
		}
		return 0
	}
	var paths map[string]string
	if !privateJSON(*path, &paths) || len(paths) == 0 || len(paths) > 1024 {
		fmt.Fprintln(diag, "invalid private certificate inventory or warning period")
		return 2
	}
	type entry struct {
		Role   string     `json:"role"`
		Status string     `json:"status"`
		Expiry *time.Time `json:"expires_at,omitempty"`
	}
	now := time.Now().UTC()
	code := 0
	var rows []entry
	for role, path := range paths {
		raw, err := securefiles.Read(path, 1<<20)
		row := entry{Role: role, Status: "unreadable"}
		raw = bytes.TrimSpace(raw)
		for err == nil && len(raw) > 0 {
			block, rest := pem.Decode(raw)
			if role == "" || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 || block.Type != "CERTIFICATE" {
				row.Status = "invalid"
				break
			}
			cert, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				row.Status = "invalid"
				break
			}
			if row.Expiry == nil || cert.NotAfter.Before(*row.Expiry) {
				row.Expiry = &cert.NotAfter
			}
			if now.Before(cert.NotBefore) {
				row.Status = "not_yet_valid"
				break
			}
			row.Status = "current"
			raw = bytes.TrimSpace(rest)
		}
		if row.Status == "current" {
			if !now.Before(*row.Expiry) {
				row.Status = "expired"
			} else if !now.Add(*within).Before(*row.Expiry) {
				row.Status = "renew_soon"
			}
		}
		if row.Status != "current" {
			code = 1
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b entry) int { return strings.Compare(a.Role, b.Role) })
	if json.NewEncoder(out).Encode(rows) != nil {
		return 1
	}
	return code
}

// Wait only for a fresh independent witness to be published atomically.
// No data mutation, marker creation, replay, extension or automatic retry.
func waitNativeRecoveryWitness(ctx context.Context, path string, deadline time.Time, valid func(time.Time) bool) error {
	if ctx == nil || path == "" || valid == nil {
		return admission.ErrRenewal
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		now := time.Now().UTC()
		if ctx.Err() != nil || !now.Before(deadline) || !valid(now) {
			return admission.ErrRenewal
		}
		info, e := os.Lstat(path)
		if e == nil {
			if !info.Mode().IsRegular() {
				return admission.ErrRenewal
			}
			return nil
		}
		if !os.IsNotExist(e) {
			return admission.ErrRenewal
		}
		select {
		case <-ctx.Done():
			return admission.ErrRenewal
		case <-ticker.C:
		}
	}
}
