package incussetup

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxBridgeDPKGStatusBytes  = 64 << 20
	maxBridgeDPKGStatusLine   = 64 << 10
	maxBridgeDPKGStatusFields = 256
	maxBridgeDPKGStatusKey    = 128
)

var (
	errBridgeDPKGStatus = errors.New("ambiguous dnsmasq-base package state")
	bridgeDPKGField     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

// This classification is lexical only. Neither result is an authenticated
// observation, classification of dependency closure, or permission to install.
type bridgeDPKGState uint8

const (
	bridgeDPKGNoCleanRecord bridgeDPKGState = iota
	bridgeDPKGNotPresent
	bridgeDPKGInstalled
)

type bridgeDPKGStatusRow struct {
	state   bridgeDPKGState
	version string
}

// classifyCompleteBridgeDPKGStatus is for an exact bounded snapshot of the
// native dpkg database status file, never dpkg-query output. Before calling,
// a future trusted reader must establish successful EOF and a stable file
// incarnation, reject pending dpkg updates, and independently bind the native
// architecture to that same host and observation window. No terminator or
// locally computed digest can prove those external facts.
func classifyCompleteBridgeDPKGStatus(raw []byte, native string) (bridgeDPKGStatusRow, error) {
	refuse := func() (bridgeDPKGStatusRow, error) { return bridgeDPKGStatusRow{}, errBridgeDPKGStatus }
	if !bridgeInputNativeArchitecture(native) || len(raw) < 2 || len(raw) > maxBridgeDPKGStatusBytes ||
		!bytes.HasSuffix(raw, []byte("\n\n")) || !utf8.Valid(raw) ||
		bytes.IndexFunc(raw, func(r rune) bool { return r != '\n' && r != '\t' && unicode.IsControl(r) }) >= 0 {
		return refuse()
	}
	type stanza struct {
		pkg, arch, status, version []byte
		fields                     map[string]struct{}
		open, canContinue          bool
	}
	var row stanza
	out := bridgeDPKGStatusRow{state: bridgeDPKGNotPresent}
	records, seen := 0, false
	for len(raw) > 0 {
		line, rest, ok := bytes.Cut(raw, []byte{'\n'})
		if !ok || len(line) > maxBridgeDPKGStatusLine {
			return refuse()
		}
		raw = rest
		if len(line) == 0 {
			if !row.open {
				continue
			}
			if !bridgePackageNamePattern.Match(row.pkg) || !bridgeArchitecturePattern.Match(row.arch) ||
				!bridgeDPKGStatusSyntax(row.status) ||
				(row.version == nil && !bytes.HasSuffix(row.status, []byte(" not-installed"))) ||
				(row.version != nil && !bridgeDebianVersion(string(row.version))) {
				return refuse()
			}
			records++
			if string(row.pkg) == bridgeDependencyPlanRoot {
				if seen || string(row.arch) != native {
					return refuse()
				}
				seen = true
				switch string(row.status) {
				case "install ok installed", "hold ok installed":
					if row.version == nil {
						return refuse()
					}
					out = bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: string(row.version)}
				case "unknown ok not-installed", "purge ok not-installed":
					if row.version != nil {
						return refuse()
					}
				default:
					// Includes residual configuration, interrupted and
					// reinstreq states; never collapse them into absence.
					return refuse()
				}
			}
			row = stanza{}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !row.open || !row.canContinue || len(bytes.TrimSpace(line)) == 0 {
				return refuse()
			}
			continue
		}
		key, val, ok := bytes.Cut(line, []byte{':'})
		if !ok || len(key) > maxBridgeDPKGStatusKey || !bridgeDPKGField.Match(key) ||
			len(row.fields) >= maxBridgeDPKGStatusFields {
			return refuse()
		}
		folded := strings.ToLower(string(key)) // Field names have already been restricted to ASCII.
		if _, duplicate := row.fields[folded]; duplicate {
			return refuse()
		}
		if row.fields == nil {
			row.fields = make(map[string]struct{})
		}
		row.fields[folded] = struct{}{}
		row.open, row.canContinue = true, true
		for _, field := range []struct {
			canonical string
			target    *[]byte
		}{{"Package", &row.pkg}, {"Architecture", &row.arch}, {"Status", &row.status}, {"Version", &row.version}} {
			canonical := []byte(field.canonical)
			if !bytes.EqualFold(key, canonical) {
				continue
			}
			if !bytes.Equal(key, canonical) || *field.target != nil || len(val) < 2 || val[0] != ' ' ||
				len(val) > 1025 || !bytes.Equal(bytes.TrimSpace(val[1:]), val[1:]) {
				return refuse()
			}
			*field.target = val[1:]
			row.canContinue = false
			break
		}
	}
	if records == 0 || row.open {
		return refuse()
	}
	return out, nil
}

func bridgeDPKGStatusSyntax(raw []byte) bool {
	want, rest, ok := bytes.Cut(raw, []byte{' '})
	if !ok {
		return false
	}
	switch string(want) {
	case "unknown", "install", "hold", "deinstall", "purge":
	default:
		return false
	}
	flag, value, ok := bytes.Cut(rest, []byte{' '})
	if !ok || (string(flag) != "ok" && string(flag) != "reinstreq") {
		return false
	}
	switch string(value) {
	case "not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed":
		return true
	}
	return false
}
