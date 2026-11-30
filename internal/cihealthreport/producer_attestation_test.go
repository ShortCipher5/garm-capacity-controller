package cihealthreport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestAttestedProducerPublication(t *testing.T) {
	manifest, archives := fixtureManifest(t, fixtureAttemptKey,
		fixtureArtifact{id: 321, job: 8001, shard: "known-shard", entry: "reports/a.xml",
			xml: []byte(`<testsuite><testcase name="unit"><failure/></testcase></testsuite>`)})
	row := manifest.Artifacts[0]
	job := cihealth.JobKey{Attempt: fixtureAttemptKey, JobID: 8001}
	now := time.Now()
	envelope := ProducerEnvelope{
		Attempt:          fixtureAttemptKey,
		SignerGeneration: 1,
		Issued:           now.Add(-time.Second),
		Expires:          now.Add(time.Minute),
		Claims: []ReviewedReportProducerClaim{{
			Job: job, CheckRunID: 9001, ArtifactID: 321, Shard: "known-shard", Retry: 0,
			ArchiveBytes: row.ArchiveBytes, ArchiveSHA256: row.ArchiveSHA256,
			EntryName: row.EntryName, EntryBytes: row.EntryBytes, EntrySHA256: row.EntrySHA256,
		}},
	}
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := CanonicalProducerEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"pass", "forged", "foreign repository", "sibling attempt",
		"wrong shard", "wrong retry", "wrong check", "archive substitution", "revoked after download", "revoked before visibility"} {
		t.Run(scenario, func(t *testing.T) {
			scope := fixtureScope{fixtureAttemptKey: true}
			in := producerAttestationInput{
				scope: scope, manifest: manifest, envelope: envelope,
				signature: ed25519.Sign(private, signed),
				jobs: func(cihealth.AttemptKey) ([]ObservedReportProducerJob, bool) {
					id := int64(9001)
					if scenario == "wrong check" {
						id++
					}
					return []ObservedReportProducerJob{{Job: job, CheckRunID: id}}, true
				},
			}
			grant := producerSigner{generation: 1}
			copy(grant.public[:], key)
			in.signer = func(k cihealth.AttemptKey) (producerSigner, bool) { return grant, k == fixtureAttemptKey }
			switch scenario {
			case "forged":
				in.signature[0] ^= 1
			case "foreign repository":
				scope[fixtureAttemptKey] = false
			case "sibling attempt":
				in.manifest.Attempt++
				in.envelope.Attempt.Attempt++
			case "wrong shard", "wrong retry":
				in.manifest.Artifacts = append([]ReportManifestArtifact(nil), manifest.Artifacts...)
				jobRow := *row.Job
				if scenario == "wrong shard" {
					jobRow.Shard = "another"
				} else {
					jobRow.Retry++
				}
				in.manifest.Artifacts[0].Job = &jobRow
			}
			reads, publications := 0, 0
			err := ingestProducerArtifacts(t.Context(), in, func(_ context.Context, id, size int64, digest [32]byte) ([]byte, error) {
				reads++
				if id != row.ArtifactID || size != row.ArchiveBytes || digest != row.ArchiveSHA256 {
					t.Fatal("non-exact archive request")
				}
				data := append([]byte(nil), archives[0].Bytes...)
				if scenario == "archive substitution" {
					data[0] ^= 1
				}
				if scenario == "revoked after download" {
					grant.generation++
				}
				return data, nil
			}, func(report IngestedReports, current func() bool) error {
				if scenario == "revoked before visibility" {
					scope[fixtureAttemptKey] = false
					if current() {
						t.Fatal("revoked scope can still publish")
					}
					scope[fixtureAttemptKey] = true
					if current() {
						t.Fatal("old publication guard revived")
					}
					return errors.New("revoked")
				}
				if !current() || len(report.Proved) != 1 || report.Proved[0].Report.Summary().Failed != 1 {
					t.Fatal("verified report did not reach output")
				}
				publications++
				return nil
			})
			wantRead := scenario == "pass" || scenario == "archive substitution" ||
				scenario == "revoked after download" || scenario == "revoked before visibility"
			if (reads == 1) != wantRead || reads > 1 || (scenario == "pass") != (err == nil && publications == 1) {
				t.Fatalf("reads=%d, publications=%d, error=%v", reads, publications, err)
			}
			if scenario != "pass" && (err == nil || publications != 0) {
				t.Fatal("invalid evidence reached the dashboard")
			}
		})
	}
}
