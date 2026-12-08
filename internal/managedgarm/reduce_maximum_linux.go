package managedgarm

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stocksettingswire"
)

// stockPoolUpdate is the complete existing managed PUT payload. Do not add a
// field merely because stock Garm supports it; this session can pause or reduce
// the maximum, but it never changes idle settings, re-enables or raises limits.
type stockPoolUpdate struct {
	Maximum *uint64 `json:"max_runners,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

func decodeStockPoolUpdate(raw []byte) (stockPoolUpdate, error) {
	if len(raw) > 4096 {
		return stockPoolUpdate{}, ErrBoundary
	}
	fields, e := keyedJSONObject(raw, true)
	if e != nil || len(fields) == 0 {
		return stockPoolUpdate{}, ErrBoundary
	}
	var u stockPoolUpdate
	for key, value := range fields {
		switch key {
		case "max_runners":
			if json.Unmarshal(value, &u.Maximum) != nil || u.Maximum == nil || *u.Maximum > 1000000 {
				return stockPoolUpdate{}, ErrBoundary
			}
		case "enabled":
			if json.Unmarshal(value, &u.Enabled) != nil || u.Enabled == nil || *u.Enabled {
				return stockPoolUpdate{}, ErrBoundary
			}
		default:
			return stockPoolUpdate{}, ErrBoundary
		}
	}
	return u, nil
}

// maximumReductionFingerprint checks the exact stock identity and tuple,
// then fingerprints the same settings as the review reader. Runtime children
// are not settings and cannot release or delete anything.
// Pinned stock source omits zero min-idle, but our topology check does not
// establish which serializer the running image uses. Absence is not zero.
func maximumReductionFingerprint(raw []byte, pool string, target uint64) (string, error) {
	if !utf8.Valid(raw) {
		return "", ErrBoundary
	}
	fields, e := keyedJSONObject(raw, true)
	if e != nil {
		return "", ErrBoundary
	}
	var id string
	var maximum, minimum *uint64
	for _, fixed := range []struct {
		name string
		dest any
	}{{"id", &id}, {"max_runners", &maximum}, {"min_idle_runners", &minimum}} {
		for key := range fields {
			if key != fixed.name && strings.EqualFold(key, fixed.name) {
				return "", ErrBoundary
			}
		}
		if json.Unmarshal(fields[fixed.name], fixed.dest) != nil {
			return "", ErrBoundary
		}
	}
	if id != pool || maximum == nil || minimum == nil || target == 0 || target > 1000000 || *maximum > 1000000 || *minimum > *maximum || target >= *maximum || target < *minimum {
		return "", ErrBoundary
	}
	return stocksettingswire.Fingerprint(fields), nil
}

type maximumReductionExchange func(context.Context, string, string, string, any) ([]byte, error)
type maximumReductionReviewKey struct{}
type maximumReductionReview struct {
	session        *Session
	pool, expected string
	target         uint64
}

// BindMaximumReductionReview carries an already-reviewed request between the
// concrete local management client and this same Session. It is never sent
// over HTTP, not an upstream ETag, not a writer grant, and cannot prove stock
// atomicity. Invalid input shadows any earlier binding.
func (s *Session) BindMaximumReductionReview(ctx context.Context, pool, expected string, target uint64) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, maximumReductionReviewKey{}, maximumReductionReview{s, pool, expected, target})
}

// Called with the same root Session lock held by RoundTrip. exchange is the
// fixed, topology-checked Session exchange in production, not caller input.
func (s *Session) exchangeMaximumReduction(ctx context.Context, pool string, update stockPoolUpdate, exchange maximumReductionExchange) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !stockUUID(pool) || update.Maximum == nil || *update.Maximum == 0 || *update.Maximum > 1000000 || exchange == nil {
		return nil, ErrBoundary
	}
	review, ok := ctx.Value(maximumReductionReviewKey{}).(maximumReductionReview)
	if !ok || review.session != s || review.pool != pool || review.target != *update.Maximum || len(review.expected) != 64 {
		return nil, ErrBoundary
	}
	rawPin, err := hex.DecodeString(review.expected)
	if err != nil || hex.EncodeToString(rawPin) != review.expected {
		return nil, ErrBoundary
	}
	path := "/api/v1/pools/" + pool
	current, err := exchange(ctx, http.MethodGet, path, s.token, nil)
	if err != nil || ctx.Err() != nil {
		return nil, ErrBoundary
	}
	fresh, err := maximumReductionFingerprint(current, pool, *update.Maximum)
	if err != nil || fresh != review.expected || ctx.Err() != nil {
		return nil, ErrBoundary
	}
	return exchange(ctx, http.MethodPut, path, s.token, update)
}
