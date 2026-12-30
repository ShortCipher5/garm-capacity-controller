//go:build linux

package managedgarm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"golang.org/x/sys/unix"
)

// This jointly rehearses the native admission transaction and the managed
// signed-review boundary. Compile the admission and managed test binaries,
// then execute both in the same private tmpfs /etc namespace. The native test
// writes an opt-in fixture containing its actual renewed WAL proof and only
// its independently generated synthetic reviewer key. No Docker, production
// ingress, or real operator credential is accessed by this test.
func TestPostTerminalNativeFixtureSignedContinuation(t *testing.T) {
	if os.Getenv("GARM_TEST_RENEWAL_PRIVATE_ETC") != "1" {
		t.Skip("requires explicitly isolated admission fixture export")
	}
	var stat unix.Statfs_t
	if os.Geteuid() != 0 || unix.Statfs("/etc", &stat) != nil || stat.Type != unix.TMPFS_MAGIC {
		t.Fatal("refuse to use a real /etc")
	}
	marker, e := os.ReadFile("/etc/.garm-private-renewal-test")
	if e != nil || string(marker) != "isolated fixture\n" {
		t.Fatal("missing fixture-only marker")
	}
	raw, e := os.ReadFile("/etc/.garm-private-renewal-output.json")
	if e != nil {
		t.Fatal("run the isolated native exporter first", e)
	}
	var x struct {
		Receipt                      admission.DIRRenewalReceipt
		Prior                        admission.ProspectivePilotProof
		PriorObservation             admission.PilotWriterObservation
		Current                      admission.PilotWriterObservation
		FixtureReviewerPrivateKeyHex string
		HistoricalPhysicalConfig     []byte
		InitialPhysicalConfig        []byte
		RenewedUpstreamDER           []byte
	}
	if e = json.Unmarshal(raw, &x); e != nil {
		t.Fatal("native fixture decode", e)
	}
	encode := func(v any) []byte {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	receipt, prior, writer := x.Receipt, x.Prior, x.Current
	keyBytes, e := hex.DecodeString(x.FixtureReviewerPrivateKeyHex)
	if e != nil || len(keyBytes) != ed25519.PrivateKeySize {
		t.Fatal("invalid synthetic fixture key")
	}
	key := ed25519.PrivateKey(keyBytes)
	if !receipt.ValidPostTerminalTransition() || !admission.VerifyPostTerminalRenewalPlatformRecords(receipt) ||
		writer.Prospective == nil || writer.Prospective.PostTerminalRenewal == nil ||
		writer.Prospective.PostTerminalRenewal.Digest() != receipt.Digest() || writer.Status.Generation != 2 ||
		!prior.ValidAuditSuffix() || !writer.Prospective.ValidAuditSuffix() || len(prior.BirthScopes) != 2 ||
		prior.GatewaySuccessorExclusionRelease == nil || len(receipt.Plan.PostTerminalTrustPins) != 1 {
		t.Fatal("missing actual committed native renewal or renewed WAL proof")
	}
	// Reconstruct only the historical paused binding from the native proof;
	// the actual original and effective authority values are not guessed.
	scopes := append([]admission.ProspectivePilotScope(nil), prior.BirthScopes...)
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].PoolID < scopes[j].PoolID })
	old := PausedPilotWriterBinding{
		AuthorityID: prior.AuthorityID, QualificationID: prior.QualificationID, GroupID: scopes[0].GroupID,
		GatewayClientLeafSHA256: prior.GatewayClientLeafSHA256, AllocatorClientLeafSHA256: prior.AllocatorClientLeafSHA256,
		WriterServerLeafSHA256: receipt.Plan.Original.Spec.WriterAuthorityID, Generation: prior.Generation,
		PauseOperationSequence: prior.PauseOperationSequence, LedgerDevice: prior.LedgerDevice, LedgerInode: prior.LedgerInode,
		IdentityDevice: prior.IdentityDevice, IdentityInode: prior.IdentityInode, ActivationSHA256: prior.ActivationSHA256,
		PauseOperationSHA256: prior.PauseOperationSHA256,
	}
	var pair poolPair
	for i, s := range scopes {
		pair.IDs[i], pair.Binding.Repositories[i] = s.PoolID, s.RepositoryID
		old.BirthReceiptSHA256[i], old.RepositoryNumericIDs[i] = s.BirthReceiptSHA256, s.RepositoryNumericID
		old.ProviderNames[i], old.ProviderClientLeaves[i] = s.ProviderName, s.ProviderClientLeaf
		old.Hosts[i], old.Repositories[i] = s.Host, s.RepositoryID
	}
	oldPin, e := old.validate(pair, prior.LineageID)
	if e != nil {
		t.Fatal("historic native binding", e)
	}
	effective, e := postTerminalEffectiveWriter(old, pair, prior.LineageID, receipt)
	if e != nil {
		t.Fatal("effective generation-2 bridge rejected actual native receipt", e)
	}
	effectivePin, e := effective.validate(pair, prior.LineageID)
	if e != nil || effective.Generation != 2 || effective.AuthorityID != writer.Status.AuthorityID {
		t.Fatal("wrong effective binding", e)
	}

	// Native fixture exports the historical successor reference as an opaque
	// digest. The managed topology below is synthetic and generation-distinct,
	// not a reconstruction of the historical Docker successor receipt.
	r, _, _, evidence, _, _, _, _ := initialURLReviewFixture(t)
	r.Generation.ControllerUUID = prior.ControllerID
	original := encode(r)
	originalSig := ed25519.Sign(key, original)
	g := r.Generation
	g.PassthroughGeneration = strings.Repeat("7", 64)
	g.PIDs = [3]int{201, 202, 203}
	g.Starts = [3]uint64{10, 11, 12}
	g.Namespace, g.NamespaceInode = "net:[223]", 223
	first := receipt.Applied.Add(time.Nanosecond).UTC()
	last := first.Add(time.Nanosecond)
	if !writer.ObservedAt.After(last) || !writer.Prospective.ObservedAt.After(last) {
		t.Fatal("native fixture lacks strictly ordered fresh generation time interval")
	}
	o := enrolledObservation{
		Pair: pair, LineageID: prior.LineageID, PlanSHA256: strings.Repeat("8", 64), Initial: hashBytes(original),
		Generation: g, GatewaySuccessorSHA256: prior.GatewaySuccessorExclusionRelease.ReceiptSHA256,
		GatewaySuccessorRestartFromSHA256: r.Generation.PassthroughGeneration,
		RestartFirstStartedAt:             first.Format(time.RFC3339Nano), RestartLastStartedAt: last.Format(time.RFC3339Nano),
		PausedWriterSHA256: oldPin, PausedWriterBinding: string(encode(old)),
		PostTerminalRenewalSHA256: receipt.Digest(), EffectivePausedWriterSHA256: effectivePin,
		EffectivePausedWriterBinding: string(encode(effective)),
	}
	writerRaw := encode(writer)
	if !pausedWriterMatches(writer, o) || !postTerminalWriterValid(writer, o) {
		t.Fatal("actual generation-2 native proof not accepted at managed writer boundary")
	}
	if !prospectiveAuditExtends(encode(x.PriorObservation), writerRaw) {
		t.Fatal("complete signed native history did not extend predecessor")
	}
	if _, e := checkPilotWriter(writerRaw, o, time.Now().UTC()); e != nil {
		t.Fatal("managed writer review preflight", e)
	}

	// Independent attestation uses the portable receipt's actual renewed
	// self-signed upstream certificate and configuration bytes. The process
	// and listener IDs are synthetic (the live physical probe is a separate
	// qualification). No physical paths are read from the B test namespace.
	pin := receipt.Plan.PostTerminalTrustPins[0]
	physical := postTerminalUpstreamEvidence{
		Version: "managed-post-terminal-upstream-trust/v1", NativeRenewalSHA256: receipt.Digest(),
		GatewaySuccessorSHA256: o.GatewaySuccessorSHA256, EnrolledObservationSHA256: stockRenewalDigest(o),
		Endpoint: pin.Endpoint, Generation: g, PreviousConfigSHA256: pin.PreviousConfigSHA256,
		InstalledConfigSHA256: pin.InstalledConfigSHA256, PreviousLeafSHA256: pin.Previous, CurrentLeafSHA256: pin.Installed,
		KeySHA256: pin.KeySHA256, PreviousConfigPath: "/fixture/previous.json", InitialConfigPath: "/fixture/initial.json",
		InstalledConfigPath: "/fixture/current.json", InitialConfig: x.InitialPhysicalConfig, ActiveConfig: x.InitialPhysicalConfig,
		LeaseExpiresAt: pin.IngressExpiresAt, LeafDER: x.RenewedUpstreamDER, IngressPID: 301, IngressStart: 1000,
		IngressExecutableSHA256: pin.IngressExecutableSHA256, PublicListenerIdentity: "301:1000:1:2:3:" + pin.IngressExecutableSHA256,
		PrivateListenerIdentity: "301:1000:1:2:4:" + pin.IngressExecutableSHA256, ObservedAt: time.Now().UTC(),
	}
	if hashBytes(x.HistoricalPhysicalConfig) != pin.PreviousConfigSHA256 ||
		hashBytes(x.InitialPhysicalConfig) != pin.InstalledConfigSHA256 {
		t.Fatal("native config export differs from signed renewal pins")
	}
	physicalRaw, observation := encode(physical), encode(o)
	physicalSig, e := SignPostTerminalUpstreamObservation(key, physicalRaw, encode(receipt), observation)
	if e != nil {
		t.Fatal("independent physical fixture signing", e)
	}
	for role, data := range evidence {
		var ev initialControllerURLRouteEvidence
		if e := json.Unmarshal(data, &ev); e != nil {
			t.Fatal(e)
		}
		ev.Generation, ev.ObservedAt = g, physical.ObservedAt
		evidence[role] = encode(ev)
	}
	signed, sig, e := SignEnrolledReview(key, observation, writerRaw, evidence, original, originalSig, physicalRaw, physicalSig)
	if e != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), signed, sig) {
		t.Fatal("actual native generation-2 enrolled review signing", e)
	}

	// B verifies its own root markers plus the prior writer bytes and reviewer
	// material. The portable physical evidence is intentionally outside B.
	_, f := enrollmentFixture(t)
	put := func(name string, b []byte) {
		t.Helper()
		if e := f.root.WriteFile(name, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(postTerminalReceiptName, encode(receipt))
	put(postTerminalPriorName, encode(prior))
	if _, e := postTerminalReceipt(f, receipt.Digest()); e != nil {
		t.Fatal("native B floor or prior proof refused", e)
	}
	// SignOfflineRouteReview can supply the original review public PEM without
	// making a private key accessible to the supervisor.
	_, _, pub, e := SignOfflineRouteReview(key, encode(map[string]any{"generation": g, "initial_review_sha256": o.Initial}), evidence, nil, nil, original, originalSig)
	if e != nil {
		t.Fatal("original reviewer public material", e)
	}
	intent := initialControllerURLIntent{Review: r, ReviewSHA256: o.Initial, ReviewerSPKISHA256: prior.GatewaySuccessorExclusion.ReviewKeySHA256}
	put("controller-url-review-public.pem", pub)
	for role, data := range evidence {
		put(o.reviewPrefix()+role+"-evidence.json", data)
	}
	put(o.reviewPrefix()+"review.sig", sig)
	put(o.reviewPrefix()+"writer.json", writerRaw)
	put(o.reviewPrefix()+postTerminalUpstreamEvidenceFile, physicalRaw)
	put(o.reviewPrefix()+postTerminalUpstreamSignatureFile, physicalSig)
	check := func() error {
		_, e := currentReviewDeadline(f, intent, r, g, signed, &o)
		return e
	}
	if e := check(); e != nil {
		t.Fatal("B verified native renewed writer + signed physical + enrolled review", e)
	}

	// A self-contained portable receipt may not replace the exact local fence
	// key or seal. Any marker modifications are isolated to this test's tmpfs;
	// restore them even if a negative case fails.
	for _, path := range []string{"/etc/garm-tier1-fence-ed25519", "/etc/garm-tier1-sealed-" + prior.LineageID} {
		t.Run("platform_"+strings.Split(path, "/")[2], func(t *testing.T) {
			saved := path + ".fixture-backup"
			if e := os.Rename(path, saved); e != nil {
				t.Fatal(e)
			}
			defer func() {
				_ = os.Remove(path)
				if e := os.Rename(saved, path); e != nil {
					t.Error("restore private fixture marker", e)
				}
			}()
			if _, e := postTerminalReceipt(f, receipt.Digest()); e == nil {
				t.Fatal("missing native trust floor accepted")
			}
			if e := check(); e == nil {
				t.Fatal("current renewed review bypassed missing native trust floor")
			}
			if e := os.WriteFile(path, []byte(strings.Repeat("d", 64)+"\n"), 0444); e != nil {
				t.Fatal(e)
			}
			if _, e := postTerminalReceipt(f, receipt.Digest()); e == nil {
				t.Fatal("wrong native trust floor accepted")
			}
			if e := check(); e == nil {
				t.Fatal("current renewed review bypassed wrong native trust floor")
			}
		})
	}
	if _, e := postTerminalReceipt(f, receipt.Digest()); e != nil {
		t.Fatal("restored isolated platform records rejected", e)
	}
	put(postTerminalPriorName, []byte("{}"))
	if _, e := postTerminalReceipt(f, receipt.Digest()); e == nil {
		t.Fatal("replaced historic prior proof accepted")
	}
	put(postTerminalPriorName, encode(prior))

	// A forged independent signature, stale observation, altered endpoint,
	// DER, installed config, and different managed generation must all fail.
	_, wrongKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := SignPostTerminalUpstreamObservation(wrongKey, physicalRaw, encode(receipt), observation); e == nil {
		t.Fatal("wrong independent reviewer signed")
	}
	for _, mutate := range []func(*postTerminalUpstreamEvidence){
		func(v *postTerminalUpstreamEvidence) { v.ObservedAt = receipt.Applied.Add(-time.Minute) },
		func(v *postTerminalUpstreamEvidence) { v.LeafDER = []byte("wrong DER") },
		func(v *postTerminalUpstreamEvidence) { v.Endpoint = "127.0.0.2:18443" },
		func(v *postTerminalUpstreamEvidence) { v.ActiveConfig = []byte("{}") },
		func(v *postTerminalUpstreamEvidence) { v.Generation.Starts[0]++ },
	} {
		v := physical
		mutate(&v)
		bad := encode(v)
		if _, e := SignPostTerminalUpstreamObservation(key, bad, encode(receipt), observation); e == nil {
			t.Fatal("tampered witness received independent signature")
		}
		// Even a cryptographically valid signature over malformed or stale
		// evidence must be rejected by the consumer of the independent report.
		forged := ed25519.Sign(key, append([]byte(postTerminalUpstreamDomain), bad...))
		if _, _, e := SignEnrolledReview(key, observation, writerRaw, evidence, original, originalSig, bad, forged); e == nil {
			t.Fatal("enrolled signer trusted malformed independently signed material")
		}
		put(o.reviewPrefix()+postTerminalUpstreamEvidenceFile, bad)
		put(o.reviewPrefix()+postTerminalUpstreamSignatureFile, forged)
		if e := check(); e == nil {
			t.Fatal("changed physical evidence accepted against original review")
		}
	}
	put(o.reviewPrefix()+postTerminalUpstreamEvidenceFile, physicalRaw)
	put(o.reviewPrefix()+postTerminalUpstreamSignatureFile, ed25519.Sign(wrongKey, append([]byte(postTerminalUpstreamDomain), physicalRaw...)))
	if e := check(); e == nil {
		t.Fatal("wrong reviewer signature accepted by B")
	}
	put(o.reviewPrefix()+postTerminalUpstreamSignatureFile, physicalSig)
	changed := o
	changed.Generation.NamespaceInode++
	if _, _, e := SignEnrolledReview(key, encode(changed), writerRaw, evidence, original, originalSig, physicalRaw, physicalSig); e == nil {
		t.Fatal("signed physical observation replayed into another generation")
	}
	put(o.reviewPrefix()+"writer.json", encode(x.PriorObservation))
	if e := check(); e == nil {
		t.Fatal("generation-1 writer proof replayed into renewed plan")
	}
	put(o.reviewPrefix()+"writer.json", writerRaw)
	if e := check(); e != nil {
		t.Fatal("exact original signed material was not recoverable in fixture", e)
	}

	// A monotone lease replay rejection uses the actual first signed approval,
	// not a hand-constructed receipt. Only expiry changes; old evidence stays
	// valid for its original historical review, not the advanced floor.
	var review initialCurrentControllerRouteReview
	if e := json.Unmarshal(signed, &review); e != nil || review.Pilot == nil {
		t.Fatal("missing committed lease approval")
	}
	var cfg postTerminalIngressConfig
	if e := json.Unmarshal(physical.ActiveConfig, &cfg); e != nil {
		t.Fatal(e)
	}
	advanced := physical
	advanced.LeaseExpiresAt = physical.LeaseExpiresAt.Add(time.Hour)
	cfg.ExpiresAt = advanced.LeaseExpiresAt.UTC().Format(time.RFC3339Nano)
	advanced.ActiveConfig = encode(cfg)
	advanced.InstalledConfigSHA256 = hashBytes(advanced.ActiveConfig)
	advanced.ObservedAt = time.Now().UTC()
	advancedRaw := encode(advanced)
	if bytes.Equal(physicalRaw, advancedRaw) {
		t.Fatal("advanced lease did not change evidence")
	}
	advancedSig, e := SignPostTerminalUpstreamObservation(key, advancedRaw, encode(receipt), observation)
	if e != nil {
		t.Fatal("exact monotone expiry change refused", e)
	}
	nextRaw, nextSig, e := SignEnrolledReview(key, observation, writerRaw, evidence, original, originalSig, advancedRaw, advancedSig)
	var nextReview initialCurrentControllerRouteReview
	if e != nil || json.Unmarshal(nextRaw, &nextReview) != nil || nextReview.Pilot == nil ||
		!monotonePostTerminalLease(*review.Pilot, *nextReview.Pilot) || monotonePostTerminalLease(*nextReview.Pilot, *review.Pilot) {
		t.Fatal("lease continuation or rollback fence")
	}
	put(o.reviewPrefix()+postTerminalUpstreamEvidenceFile, advancedRaw)
	put(o.reviewPrefix()+postTerminalUpstreamSignatureFile, advancedSig)
	put(o.reviewPrefix()+"review.sig", nextSig)
	if _, e := currentReviewDeadline(f, intent, r, g, nextRaw, &o); e != nil {
		t.Fatal("B rejected actual signed advanced lease review", e)
	}
	t.Log("actual native generation-2 receipt and WAL proof -> local fence floor -> managed effective writer -> independently signed synthetic physical evidence -> enrolled signature -> B verification PASS")
}
