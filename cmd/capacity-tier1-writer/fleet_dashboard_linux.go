//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"github.com/ShortCipher5/garm-capacity-controller/internal/certhealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/delivery"
	"github.com/ShortCipher5/garm-capacity-controller/internal/recoveryset"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostmetrics"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type writerFleetDashboardConfig struct {
	EvidenceKeys               admission.EvidenceKeys         `json:"evidence_keys,omitempty"`
	Trial                      *admission.TrialRules          `json:"policy_trial,omitempty"`
	Prediction                 *adminview.PredictionConfig    `json:"prediction,omitempty"`
	Delivery                   *delivery.Config               `json:"delivery,omitempty"`
	DatabaseHealth             adminview.DatabaseLimits       `json:"database_health,omitempty"`
	Backups                    *recoveryset.Config            `json:"backups,omitempty"`
	RightSizing                *admission.SizingConfig        `json:"right_sizing,omitempty"`
	Maintenance                bool                           `json:"maintenance,omitempty"`
	RunnerRecovery             bool                           `json:"runner_recovery,omitempty"`
	PolicyDocuments            bool                           `json:"policy_documents,omitempty"`
	TeamAccess                 bool                           `json:"team_access,omitempty"`
	Reporting                  *adminview.ReportingConfig     `json:"reporting,omitempty"`
	CertificateHealth          *certhealth.Reader             `json:"certificate_health,omitempty"`
	Capture                    *fleetCaptureConfig            `json:"capture_observations,omitempty"`
	ObservationsDirectory      string                         `json:"observations_directory,omitempty"`
	Incidents                  *adminview.IncidentConfig      `json:"incidents,omitempty"`
	CommissioningConsoleOrigin string                         `json:"commissioning_console_origin,omitempty"`
	BrokerProfileRecipesFile   string                         `json:"broker_profile_recipes_file,omitempty"`
	EnrollmentApprovalsFile    string                         `json:"enrollment_approvals_file,omitempty"`
	EnrollmentDir              string                         `json:"enrollment_dir,omitempty"`
	Listener                   writerJobUsageDashboardConfig  `json:"listener"`
	WriteToken                 string                         `json:"write_token_file,omitempty"`
	HostRosterFile             string                         `json:"host_observation_roster_file,omitempty"`
	HostObservations           hostmetrics.FleetConfiguration `json:"host_observations,omitempty"`
}

func (d writerFleetDashboardConfig) hostRoster(generation uint64) hostmetrics.FleetRoster {
	path := d.HostRosterFile
	if path == "" {
		return nil
	}
	return func() (map[string]hostmetrics.FleetOSSource, error) {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errConfig
		}
		if d.EnrollmentDir != "" {
			parent, err := filepath.EvalSymlinks(filepath.Dir(path))
			dir, dirErr := filepath.EvalSymlinks(d.EnrollmentDir)
			if err != nil || dirErr != nil || parent == dir || strings.HasPrefix(parent, dir+"/") {
				return nil, errConfig
			}
		}
		raw, err := securefiles.Read(path, gatewayrpc.MaximumRequestBytes)
		var roster struct {
			Generation uint64                               `json:"writer_generation"`
			Hosts      map[string]hostmetrics.FleetOSSource `json:"hosts"`
		}
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &roster) != nil ||
			roster.Generation != generation || roster.Hosts == nil {
			return nil, errConfig
		}
		return roster.Hosts, nil
	}
}

// The fleet credential is separately commissioned. A narrowly scoped job-usage
// credential may never acquire fleet inventory or ledger access by enabling this view.
func startWriterFleetDashboard(ctx context.Context, srv *tier1writer.Server, cfg writerServeConfig, usage *writerJobUsage, reconciler *tier1writer.GuardedDirInventoryReconciler, jobs *demandobserver.FleetJobSources) (func(), error) {
	store := srv.Store()
	activation, authority, err := store.LookupTier1Activation(ctx)
	if err != nil || authority.Status != "active" || authority.AuthorityID != srv.AuthorityID() {
		return nil, errConfig
	}
	current := func(ctx context.Context) bool {
		a, s, err := store.LookupTier1Activation(ctx)
		return err == nil && s.Status == "active" && s.AuthorityID == authority.AuthorityID &&
			s.Generation == authority.Generation && a.Spec.LineageID == activation.Spec.LineageID
	}
	var snapshot *adminview.CIHealthSnapshot
	var sizing *adminview.CISizingSnapshot
	var operatorRoots *x509.CertPool
	var writeSecret string
	var stopHistory = func() {}
	var stopEnrollment = func() {}
	var jobToken []byte
	if usage != nil {
		jobToken, err = securefiles.Read(cfg.JobUsage.Dashboard.Token, 256)
		if err != nil {
			return nil, err
		}
		defer clear(jobToken)
		snapshot = usage.snapshot
	}
	if c := cfg.FleetDashboard.RightSizing; c != nil && (!c.Valid() || jobs == nil || cfg.GuardedDirJobs == nil || cfg.FleetDashboard.WriteToken == "") {
		return nil, errConfig
	}
	if (cfg.FleetDashboard.RunnerRecovery || cfg.FleetDashboard.Maintenance) && (reconciler == nil || cfg.FleetDashboard.WriteToken == "") {
		return nil, errConfig
	}
	if !cfg.FleetDashboard.EvidenceKeys.Valid() || (cfg.FleetDashboard.TeamAccess || cfg.FleetDashboard.PolicyDocuments) && cfg.FleetDashboard.WriteToken == "" {
		return nil, errConfig
	}
	if cfg.FleetDashboard.WriteToken != "" {
		if !filepath.IsAbs(cfg.FleetDashboard.WriteToken) {
			return nil, errConfig
		}
		raw, err := securefiles.Read(cfg.FleetDashboard.WriteToken, 256)
		if err != nil {
			return nil, err
		}
		writeSecret = strings.TrimSpace(string(raw))
		clear(raw)
		if !isHex32(writeSecret) || writeSecret == strings.TrimSpace(string(jobToken)) {
			return nil, errConfig
		}
		operatorRoots = srv.TLSConfig().ClientCAs
		if operatorRoots == nil {
			return nil, errConfig
		}
	}
	var recipes []adminview.BrokerProfileRecipe
	if path := cfg.FleetDashboard.BrokerProfileRecipesFile; path != "" {
		if !filepath.IsAbs(path) || writeSecret == "" {
			return nil, errConfig
		}
		recipes, err = adminview.LoadBrokerProfileRecipes(path)
		if err != nil {
			return nil, err
		}
	}
	// Compare roles against the actual credentials loaded for each listener.
	var monitor *adminview.IncidentMonitor
	var workers *adminview.Workers
	if c := cfg.FleetDashboard.Incidents; c != nil {
		monitor, err = adminview.OpenIncidents(*c, activation.Spec.LineageID)
		if err != nil {
			return nil, err
		}
	}
	var archive *observations.Archive
	var capture *fleetCapture
	if settings := cfg.FleetDashboard.Capture; settings != nil {
		if cfg.FleetDashboard.ObservationsDirectory == "" || !settings.valid() || len(settings.Workflows) > 0 && (usage != nil || cfg.GuardedDirJobs == nil || jobs == nil) {
			return nil, errConfig
		}
		capture = &fleetCapture{config: *settings, store: store, current: current}
	}
	started := false
	if dir := cfg.FleetDashboard.ObservationsDirectory; dir != "" {
		archive, err = observations.Open(dir, activation.Spec.LineageID, false)
		if err != nil {
			return nil, err
		}
		defer func() {
			if !started {
				archive.Close()
			}
		}()
	}
	if capture != nil {
		// Only the producer receives a writable handle. HTTP queries and
		// monitor evaluations retain their physically read-only connection.
		capture.archive, err = observations.Open(cfg.FleetDashboard.ObservationsDirectory, activation.Spec.LineageID, true)
		if err != nil {
			return nil, err
		}
		defer func() {
			if !started {
				capture.archive.Close()
			}
		}()
	}
	var backups *recoveryset.Service
	if c := cfg.FleetDashboard.Backups; c != nil {
		backups, err = recoveryset.Open(*c, store, activation.Spec.LineageID, cfg.FleetDashboard.ObservationsDirectory)
		if err != nil {
			return nil, errConfig
		}
		defer func() {
			if !started {
				backups.Close()
			}
		}()
	}
	closeReports := func() {}
	defer func() {
		if !started {
			closeReports()
		}
	}()
	wrap := func(handler *adminview.Handler, token string) (http.Handler, error) {
		if len(jobToken) > 0 && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(jobToken))), []byte(token)) == 1 {
			return nil, errConfig
		}
		if err := handler.SetFleetConsole(cfg.FleetDashboard.CommissioningConsoleOrigin); err != nil {
			return nil, err
		}
		d := cfg.FleetDashboard
		priorTrial, trialErr := store.PolicyTrial(ctx)
		if trialErr != nil || d.Trial != nil && (!d.Trial.Valid(activation.Spec.LineageID, activation.Spec.OperatorClientLeaf) || writeSecret == "" || !d.PolicyDocuments) {
			return nil, errConfig
		}
		trialEnabled := d.Trial != nil || priorTrial.Open()
		handler.SetFleetFeatures(adminview.FleetFeatures{Trial: trialEnabled, Management: writeSecret != "", Prediction: d.Prediction != nil, Team: d.TeamAccess, Maintenance: d.Maintenance, Recovery: d.RunnerRecovery, Documents: d.PolicyDocuments, Sizing: d.RightSizing != nil, Enrollment: d.EnrollmentDir != "", Inventory: reconciler != nil})
		handler.SetReaderEvidence(reconciler.ReaderEvidence)
		handler.SetWriterRollout(func(ctx context.Context) map[string]string {
			if !current(ctx) {
				return nil
			}
			return srv.DirRolloutStages(ctx)
		})
		if sizing != nil {
			if err := handler.SetCISizingSnapshot(sizing); err != nil {
				return nil, err
			}
		}

		stopReports, err := handler.ConfigureReports(cfg.FleetDashboard.Reporting, activation.Spec.LineageID)
		if err != nil {
			return nil, err
		}
		closeReports = stopReports
		if err := handler.SetCertificateHealth(cfg.FleetDashboard.CertificateHealth); err != nil {
			return nil, err
		}
		handler.SetIncidents(monitor)
		handler.SetObservations(archive)
		var producer *observations.Archive
		if capture != nil {
			producer = capture.archive
		}
		sampler, ok := handler.DatabaseWorker(d.DatabaseHealth, producer)
		if !ok {
			return nil, errConfig
		}
		handler.SetJobRepository(func(source, repository string) string {
			reader := jobs.HistoryReader()
			if reader == nil || !reader.LifetimeActive() || reader.SourceID() != source {
				return ""
			}
			result := ""
			for _, r := range reader.Repositories() {
				if strconv.FormatInt(r.GitHubID, 10) == repository {
					if result != "" {
						return ""
					}
					result = r.GarmID
				}
			}
			return result
		})
		handler.SetForecastRoute(func(source, repository, workflow string, scope admission.FleetScopeRow) bool {
			reader := jobs.HistoryReader()
			if reader == nil || !reader.LifetimeActive() || reader.SourceID() != source {
				return false
			}
			repo, _ := strconv.ParseInt(repository, 10, 64)
			wf, _ := strconv.ParseInt(workflow, 10, 64)
			for _, r := range reader.Repositories() {
				if r.GitHubID == repo && r.GarmID == scope.RepositoryID {
					return srv.ForecastRoute(scope.Host, scope.PoolID, repo, wf)
				}
			}
			return false
		})
		if d.Delivery != nil && writeSecret == "" {
			return nil, errConfig
		}
		sender, err := handler.DeliveryWorker(d.Delivery, activation.Spec.LineageID, authority.Generation, current)
		if err != nil {
			return nil, errConfig
		}
		predictor, valid := handler.PredictionWorker(d.Prediction, authority.Generation, current)
		if !valid || d.Prediction != nil && writeSecret == "" {
			return nil, errConfig
		}
		workers = handler.ConfigureWorkers(authority.Generation, current, handler.TrialWorker(trialEnabled, authority.Generation, activation.Spec.OperatorClientLeaf, d.Trial, current), predictor, sender,
			sampler, handler.BackupWorker(backups, authority.Generation, current),
			adminview.WorkerSpec{Name: "requests", Owner: "Team request expiry", Enabled: d.TeamAccess, Interval: 10, Timeout: 8, Run: func(c context.Context) adminview.WorkerOutcome {
				if store.ExpireRequests(c, authority.Generation) != nil {
					return adminview.WorkerOutcome{Failure: "inspect_request_journal"}
				}
				return adminview.WorkerOutcome{}
			}},
			adminview.WorkerSpec{Name: "recovery", Owner: "Original runner owner", Enabled: d.RunnerRecovery, Interval: 15, Timeout: 75, Run: func(c context.Context) adminview.WorkerOutcome {
				if srv.CheckRecovery(c, authority.Generation, reconciler) != nil {
					return adminview.WorkerOutcome{Failure: "inspect_recovery_journal"}
				}
				return adminview.WorkerOutcome{}
			}},
			adminview.WorkerSpec{Name: "sizing", Owner: "Profile trial supervisor", Enabled: d.RightSizing != nil, Interval: 30, Timeout: 15, Run: func(c context.Context) adminview.WorkerOutcome {
				if store.MonitorSizing(c, sizingInput(srv, jobs, *d.RightSizing, authority.Generation, activation.Spec.OperatorClientLeaf), "") != nil {
					return adminview.WorkerOutcome{Failure: "trial_unavailable"}
				}
				return adminview.WorkerOutcome{}
			}},
			adminview.WorkerSpec{Name: "host-archive", Owner: "Observation publisher", Enabled: capture != nil && capture.config.HostOS, Manual: true, Interval: 60, Timeout: 5, Run: func(c context.Context) adminview.WorkerOutcome {
				if capture.collectHosts(c) != nil {
					return adminview.WorkerOutcome{Failure: "archive_incomplete"}
				}
				return adminview.WorkerOutcome{}
			}},
		)
		read := readOnlyFleetDashboard(handler, token, current)
		if writeSecret == "" {
			return read, nil
		}
		if token == writeSecret {
			return nil, errConfig
		}
		handler.SetFleetPolicyGeneration(authority.Generation)
		if len(recipes) > 0 {
			if err := handler.SetBrokerProfileRecipes(recipes); err != nil {
				return nil, err
			}
		}
		writer := &fleetPolicyHandler{remap: handler.RemapActivePoolProfile, store: store, generation: authority.Generation, operatorLeaf: activation.Spec.OperatorClientLeaf, tokenHash: sha256.Sum256([]byte("Bearer " + writeSecret))}
		if cfg.FleetDashboard.EnrollmentDir != "" {
			if !filepath.IsAbs(cfg.FleetDashboard.EnrollmentDir) {
				return nil, errConfig
			}
			manager := newFleetEnrollmentManager(srv, cfg, reconciler, jobs, handler)
			if err := manager.Load(ctx); err != nil {
				manager.Close()
				return nil, err
			}
			writer.reviewEnroll = func(call context.Context, draft adminview.ActiveScopeEnrollmentDraft) (admission.ActiveScopeReview, error) {
				return handler.ReviewActiveScopeEnrollment(call, draft, manager.currentRecipe)
			}
			writer.enroll = func(call context.Context, env admission.Tier1WriterEnvelope, draft adminview.ActiveScopeEnrollmentDraft, review string) (admission.ActiveScopeReceipt, bool, int64, error) {
				receipt, replay, seq, err := handler.EnrollActiveScope(call, env, draft, review, manager.currentRecipe)
				if err == nil && !replay {
					if loadErr := manager.Load(call); loadErr != nil && (loadErr != errStagedLaneSuspended || srv.SuspendedDirPools()[receipt.PoolID]) {
						// The ledger has committed. Even a configuration rejection
						// here must preserve the operation ID for receipt recovery.
						return receipt, replay, seq, admission.ErrUncertain
					}
				}
				return receipt, replay, seq, err
			}
			writer.reviewDetach = handler.ReviewActiveScopeDetachment
			writer.detach = func(call context.Context, env admission.Tier1WriterEnvelope, change admission.ActiveScopeDetachment) (admission.ActiveScopeReceipt, bool, int64, error) {
				manager.mu.Lock()
				defer manager.mu.Unlock()
				receipt, replay, seq, err := handler.DetachActiveScope(call, env, change)
				if err == nil && !replay {
					srv.RemoveDirLaneTemplate(change.Host, change.PoolID)
					delete(manager.templates, change.PoolID)
					srv.SetDirLaneSuspended(change.PoolID, false)
				}
				return receipt, replay, seq, err
			}
			writer.reload = manager.Load
			stopEnrollment = manager.Close
		}
		mux := http.NewServeMux()
		access := &controlAccess{inputs: func() admission.TeamInputs { return handler.RequestInputs(srv.TeamRoutes(), d.Maintenance) }, srv: srv, generation: authority.Generation, operator: writer.operatorLeaf, writeHash: writer.tokenHash, current: current, slots: make(chan struct{}, 4)}
		mux.HandleFunc(diagnosticPath, access.protect(diagnosticPath, false, access.diagnostics(handler)))
		if box := handler.Delivery(); box != nil {
			mux.HandleFunc(deliveryPath, access.protect(deliveryPath, false, access.deliveryControl(box)))
		}
		if trialEnabled {
			mux.HandleFunc(trialPath, access.protect(trialPath, false, access.trial(handler, d.Trial)))
		}
		if d.Prediction != nil {
			mux.HandleFunc(predictionPath, access.protect(predictionPath, false, access.prediction(handler, *d.Prediction)))
		}
		mux.HandleFunc(workerPath, access.protect(workerPath, false, access.workerControl(workers)))
		mux.HandleFunc(summaryPath, access.protect(summaryPath, d.TeamAccess, access.summaries(handler)))
		mux.HandleFunc(chargebackPath, access.protect(chargebackPath, d.TeamAccess, access.chargeback()))
		mux.HandleFunc(workflowDetailPath, access.protect(workflowDetailPath, d.TeamAccess, access.workflowDetail(handler)))
		mux.HandleFunc(controlCapabilitiesPath, access.protect(controlCapabilitiesPath, d.TeamAccess, access.catalogue(handler)))
		if cfg.FleetDashboard.TeamAccess {
			mux.HandleFunc(teamPath, access.protect(teamPath, true, access.team))
			mux.HandleFunc(teamSearchPath, access.protect(teamSearchPath, true, access.teamSearch(handler)))
			mux.HandleFunc(waitingPath, access.protect(waitingPath, true, access.waiting(handler)))
		}
		if c := cfg.FleetDashboard.RightSizing; c != nil {
			mux.HandleFunc(sizingPath, access.protect(sizingPath, false, access.sizing(jobs, *c)))
		}
		if cfg.FleetDashboard.Maintenance {
			mux.HandleFunc(maintenancePath, access.protect(maintenancePath, false, access.maintenance(reconciler)))
		}
		mux.HandleFunc(upgradePath, access.protect(upgradePath, false, access.upgrade(handler, d.EvidenceKeys)))
		mux.HandleFunc(retentionPath, access.protect(retentionPath, false, access.retention(handler)))
		mux.HandleFunc(recoveryPath, access.protect(recoveryPath, false, access.recovery(cfg.FleetDashboard.RunnerRecovery)))
		if cfg.FleetDashboard.PolicyDocuments {
			mux.HandleFunc(bulkPath, access.protect(bulkPath, false, access.bulk(handler, monitor != nil, d.EvidenceKeys)))
			mux.HandleFunc(budgetPath, access.protect(budgetPath, false, access.budgets))
			mux.HandleFunc(sharingPath, access.protect(sharingPath, false, access.sharing(handler)))
			mux.HandleFunc(advicePath, access.protect(advicePath, false, access.advice(handler)))
			mux.HandleFunc(documentPath, access.protect(documentPath, false, access.documents(monitor != nil, handler)))
		}
		mux.Handle("/admin/api/v1/fleet-policy", writer)
		mux.Handle("/admin/api/v1/fleet-policy/receipts/", writer)
		if monitor != nil {
			writer.incidents = monitor
			writer.current = current
			mux.Handle("/admin/api/v1/incident-action", writer)
		}
		mux.Handle("/", read)
		if cfg.FleetDashboard.TeamAccess {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// A delegated connection cannot mix the legacy fleet bearer with
				// its scoped certificate to select a different report or export.
				if strings.HasPrefix(r.URL.Path, "/admin/") && r.URL.Path != summaryPath && r.URL.Path != chargebackPath && r.URL.Path != workflowDetailPath && r.URL.Path != teamPath && r.URL.Path != waitingPath && r.URL.Path != teamSearchPath && r.URL.Path != controlCapabilitiesPath && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && tier1writer.LeafFingerprint(r.TLS.PeerCertificates[0]) != access.operator {
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				mux.ServeHTTP(w, r)
			}), nil
		}
		return mux, nil
	}
	commissioned := cfg.GuardedDirRollout != nil && cfg.GuardedDirRollout.CommissionedLiveReady()
	historyReady := make(chan struct{})
	if usage == nil && cfg.GuardedDirJobs != nil {
		snapshot, sizing, stopHistory, err = startDirFleetHistory(ctx, srv, jobs, historyReady, capture)
		if err != nil {
			return nil, err
		}
	}
	stop, err := startWriterDashboard(cfg.FleetDashboard.Listener, store, snapshot, commissioned, operatorRoots, wrap)
	if err != nil {
		stopHistory()
		return nil, err
	}
	store.EnableTeamPreferences(cfg.FleetDashboard.TeamAccess)
	close(historyReady)
	stopFleetHistory, err := hostmetrics.StartFleetObservationsWithRoster(ctx, cfg.FleetDashboard.HostObservations, store, authority.Generation, func(event string) { log.Print(event) }, cfg.FleetDashboard.hostRoster(authority.Generation))
	if err != nil {
		stop()
		stopHistory()
		stopEnrollment()
		return nil, err
	}
	monitorCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); workers.Run(monitorCtx) }()
	started = true
	return func() {
		if archive != nil {
			defer archive.Close()
		}
		if capture != nil {
			defer capture.archive.Close()
		}
		store.EnableTeamPreferences(false)
		cancel()
		<-done
		if backups != nil {
			backups.Close()
		}
		closeReports()
		stop()
		stopFleetHistory()
		stopHistory()
		stopEnrollment()
	}, nil
}

func readOnlyFleetDashboard(handler http.Handler, token string, current func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || r.URL.RawPath != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" && !strings.HasPrefix(r.URL.Path, "/assets/") {
			if !strings.HasPrefix(r.URL.Path, "/admin/api/v1/") {
				http.NotFound(w, r)
				return
			}
			values := r.Header.Values("Authorization")
			if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+token)) != 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			authorized := func() bool { return r.Context().Err() == nil && current(r.Context()) }
			if !authorized() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w = adminview.GuardCurrentResponse(w, authorized)
		}
		handler.ServeHTTP(w, r)
	})
}
