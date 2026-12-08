package incussetup

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Synthetic records follow APT 3.0.3 SendPkgsInfo plus ExpandPendingCalls,
// which adds a configure row before the hook if it wasn't already explicit.
const (
	bridgeAPTTestArchive = "/private/reviewed/dnsmasq-base_2.91-1+deb13u2_amd64.deb"
	bridgeAPTTestRow     = "dnsmasq-base - - none < 2.91-1+deb13u2 amd64 foreign "
	bridgeAPTTestConfig  = "Acquire::Proxy=https://example.invalid/?synthetic=1%25\nDPkg::Options::=synthetic%0a\nDPkg::Options::=another%20option\n"
	bridgeAPTTestPrefix  = "VERSION 3\n" + bridgeAPTTestConfig + "\n"
	bridgeAPTTestUnpack  = bridgeAPTTestRow + bridgeAPTTestArchive + "\n"
	bridgeAPTTestConf    = bridgeAPTTestRow + "**CONFIGURE**\n"
	bridgeAPTTestValid   = bridgeAPTTestPrefix + bridgeAPTTestUnpack + bridgeAPTTestConf
)

func bridgeAPTTestReview(t *testing.T) VerifiedBridgeDependencyInput {
	t.Helper()
	body, digest := verifiedBridgeDocument(t, func(d map[string]any) { d["valid_until"] = "2026-12-03T06:35:00Z" })
	review, err := DecodeVerifiedBridgeDependencyInput(body, digest, verifiedBridgeNow())
	if err != nil {
		t.Fatalf("invalid synthetic reviewed dependency: %v", err)
	}
	return review
}

func TestBridgeAPTActionsExactVersion3Stream(t *testing.T) {
	review := bridgeAPTTestReview(t)
	for _, raw := range []string{
		bridgeAPTTestValid,
		"VERSION 3\n\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"VERSION 3\nDPkg::ConfigurePending=arbitrary%20opaque%20value\n\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
	} {
		if err := ValidateBridgeAPTActions([]byte(raw), review, bridgeAPTTestArchive, verifiedBridgeNow()); err != nil {
			t.Fatalf("expected exact action rows: %v", err)
		}
	}
}

func TestBridgeAPTActionsRejectsDriftAndMalformedFraming(t *testing.T) {
	review := bridgeAPTTestReview(t)
	for name, raw := range map[string]string{
		"wrong protocol":          strings.Replace(bridgeAPTTestValid, "VERSION 3", "VERSION 2", 1),
		"CRLF":                    strings.ReplaceAll(bridgeAPTTestValid, "\n", "\r\n"),
		"missing separator":       strings.Replace(bridgeAPTTestValid, "\n\n", "\n", 1),
		"bad config record":       "VERSION 3\nsynthetic-secret-without-delimiter\n\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"bad config escape":       "VERSION 3\nKey=synthetic%q\n\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"oversized config line":   "VERSION 3\nKey=" + strings.Repeat("x", bridgeAPTMaxConfigLine) + "\n\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"too many config rows":    "VERSION 3\n" + strings.Repeat("Key=value\n", bridgeAPTMaxConfigRows+1) + "\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"oversized stream":        "VERSION 3\n" + strings.Repeat("Key="+strings.Repeat("x", 1024)+"\n", 128) + "\n" + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"unpack only":             bridgeAPTTestPrefix + bridgeAPTTestUnpack,
		"configure only":          bridgeAPTTestPrefix + bridgeAPTTestConf,
		"reverse actions":         bridgeAPTTestPrefix + bridgeAPTTestConf + bridgeAPTTestUnpack,
		"duplicate configure":     bridgeAPTTestValid + bridgeAPTTestConf,
		"duplicate unpack":        bridgeAPTTestPrefix + bridgeAPTTestUnpack + bridgeAPTTestUnpack + bridgeAPTTestConf,
		"missing final LF":        strings.TrimSuffix(bridgeAPTTestValid, "\n"),
		"partial configure":       strings.TrimSuffix(bridgeAPTTestValid, "URE**\n"),
		"trailing LF":             bridgeAPTTestValid + "\n",
		"unexpected package":      strings.ReplaceAll(bridgeAPTTestValid, "dnsmasq-base -", "dnsmasq -"),
		"additional package":      bridgeAPTTestValid + "other - - none < 1 amd64 none /private/other.deb\n",
		"arch qualified name":     strings.ReplaceAll(bridgeAPTTestValid, "dnsmasq-base -", "dnsmasq-base:amd64 -"),
		"foreign architecture":    strings.ReplaceAll(bridgeAPTTestValid, " amd64 foreign ", " arm64 foreign "),
		"wrong multiarch":         strings.ReplaceAll(bridgeAPTTestValid, " amd64 foreign ", " amd64 none "),
		"old version upgrade":     strings.ReplaceAll(bridgeAPTTestValid, " - - none < ", " 2.91-1 amd64 foreign < "),
		"old architecture":        strings.ReplaceAll(bridgeAPTTestValid, " - - none < ", " - amd64 none < "),
		"old multiarch":           strings.ReplaceAll(bridgeAPTTestValid, " - - none < ", " - - no < "),
		"wrong comparison":        strings.ReplaceAll(bridgeAPTTestValid, " < ", " = "),
		"configure wrong version": bridgeAPTTestPrefix + bridgeAPTTestUnpack + strings.Replace(bridgeAPTTestConf, "2.91-1+deb13u2 ", "2.91-1+deb13u1 ", 1),
		"wrong exact archive":     strings.Replace(bridgeAPTTestValid, "/private/reviewed/", "/tmp/", 1),
		"remove":                  strings.Replace(bridgeAPTTestValid, "**CONFIGURE**", "**REMOVE**", 1),
		"configure pending":       strings.Replace(bridgeAPTTestValid, "**CONFIGURE**", "**CONFIGURE-PENDING**", 1),
		"configure all":           bridgeAPTTestValid + "**CONFIGURE-ALL**\n",
		"alternate whitespace":    strings.Replace(bridgeAPTTestValid, " < ", "\t< ", 1),
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateBridgeAPTActions([]byte(raw), review, bridgeAPTTestArchive, verifiedBridgeNow())
			if !errors.Is(err, ErrBridgeAPTActions) || err.Error() != ErrBridgeAPTActions.Error() {
				t.Fatal("expected fixed refusal without any stream contents")
			}
		})
	}
}

func TestBridgeAPTActionsRequiresCurrentReviewAndCanonicalExactPath(t *testing.T) {
	review := bridgeAPTTestReview(t)
	for _, tc := range []struct {
		review  VerifiedBridgeDependencyInput
		archive string
		now     time.Time
	}{
		{VerifiedBridgeDependencyInput{}, bridgeAPTTestArchive, verifiedBridgeNow()},
		{review, bridgeAPTTestArchive, verifiedBridgeNow().Add(5 * time.Minute)},
		{review, "relative.deb", verifiedBridgeNow()},
		{review, "/private/../relative.deb", verifiedBridgeNow()},
		{review, "/private/has space.deb", verifiedBridgeNow()},
		{review, "/private/multi\nline.deb", verifiedBridgeNow()},
		{review, "/private/not-a-deb.rpm", verifiedBridgeNow()},
	} {
		raw := strings.Replace(bridgeAPTTestValid, bridgeAPTTestArchive, tc.archive, 1)
		if err := ValidateBridgeAPTActions([]byte(raw), tc.review, tc.archive, tc.now); !errors.Is(err, ErrBridgeAPTActions) {
			t.Fatal("invalid review or path matched")
		}
	}
}
