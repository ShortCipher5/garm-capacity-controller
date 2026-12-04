package incussetup

import (
	"bytes"
	"errors"
	"path"
	"regexp"
	"time"
)

const (
	bridgeAPTMaxStreamBytes = 128 << 10
	bridgeAPTMaxConfigLine  = 8 << 10
	bridgeAPTMaxConfigRows  = 512
)

var (
	ErrBridgeAPTActions = errors.New("APT bridge package action stream does not match review")
	bridgeAPTArchiveArg = regexp.MustCompile(`^/[a-zA-Z0-9+./_~:%-]+\.deb$`)
)

// ValidateBridgeAPTActions compares a complete APT 3.0.3
// DPkg::Pre-Install-Pkgs VERSION 3 stream against the one reviewed package.
// archiveArg is the exact separately reviewed local archive argument, not the
// relative repository filename and never a value learned from the hook.
// A path match neither checks the file nor proves that dpkg will reopen it
// unchanged.
//
// APT's dpkgpm.cc calls ExpandPendingCalls before SendPkgsInfo, so a new
// package has one unpack and one configure row (the latter may be synthetic).
// Both rows use the same pre-transaction cache old/new fields. The serializer
// omits package-less items, and APT can append global pending operations after
// running this hook. A match is not an apply lock or authority: it cannot
// prove a clean dpkg pending state, configuration/hook isolation, or what will
// execute. The wire has no end marker; the caller must supply the whole stream
// and independently establish its origin and valid completion.
//
// The config section may contain credentials. It is only framed, never
// decoded, returned, or used for any authorization or policy decision.
func ValidateBridgeAPTActions(raw []byte, review VerifiedBridgeDependencyInput, archiveArg string, now time.Time) error {
	const header = "VERSION 3\n"
	if len(raw) > bridgeAPTMaxStreamBytes || !bytes.HasPrefix(raw, []byte(header)) ||
		!review.valid(now) || len(archiveArg) > 1024 || !bridgeAPTArchiveArg.MatchString(archiveArg) ||
		path.Clean(archiveArg) != archiveArg {
		return ErrBridgeAPTActions
	}

	rest := raw[len(header):]
	for rows := 0; ; rows++ {
		line, next, ok := bytes.Cut(rest, []byte{'\n'})
		if !ok {
			return ErrBridgeAPTActions
		}
		rest = next
		if len(line) == 0 {
			break
		}
		if rows >= bridgeAPTMaxConfigRows || !bridgeAPTConfigRecord(line) {
			return ErrBridgeAPTActions
		}
	}

	// An absent old version is "- - none". Debian trixie's dnsmasq-base
	// declares Multi-Arch: foreign; its binary architecture must nevertheless
	// match the reviewed native architecture, not an architecture qualifier.
	pkg := review.Package()
	fields := pkg.Name + " - - none < " + pkg.Version + " " + pkg.Architecture + " foreign "
	want := fields + archiveArg + "\n" + fields + "**CONFIGURE**\n"
	if !bytes.Equal(rest, []byte(want)) {
		return ErrBridgeAPTActions
	}
	return nil
}

func bridgeAPTConfigRecord(line []byte) bool {
	if len(line) > bridgeAPTMaxConfigLine {
		return false
	}
	key, value, found := bytes.Cut(line, []byte{'='})
	if !found || len(key) == 0 || len(value) == 0 {
		return false
	}
	// Only check the wire framing, including percent-escape spelling. Never
	// unescape, normalize, deduplicate, or match named configuration keys.
	return bridgeAPTOpaqueConfig(key, true) && bridgeAPTOpaqueConfig(value, false)
}

func bridgeAPTOpaqueConfig(field []byte, key bool) bool {
	hex := func(c byte) bool {
		return '0' <= c && c <= '9' || 'a' <= c && c <= 'f'
	}
	for i := 0; i < len(field); i++ {
		c := field[i]
		if c <= ' ' || c > '~' || (key && c == '"') {
			return false
		}
		if c == '%' {
			if i+2 >= len(field) || !hex(field[i+1]) || !hex(field[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}
