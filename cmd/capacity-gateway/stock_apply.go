package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
)

// stockApplyConfiguration names the existing owner-private stock-apply journal
// the gateway may read. It activates no write path: the gateway never records,
// dispatches, resolves or withdraws operations; it only consumes the durable
// pause/unresolved verdict and renders the operator view.
type stockApplyConfiguration struct {
	Journal  string `json:"journal"`
	Lineage  string `json:"lineage"`
	Identity string `json:"identity"`
	Scope    string `json:"scope"`
}

var errStockApplyConfiguration = errors.New("invalid stock apply configuration")

func validateStockApplyConfiguration(c *stockApplyConfiguration) error {
	if c == nil {
		return nil
	}
	validDigest := func(value string) bool {
		raw, err := hex.DecodeString(value)
		return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == value
	}
	if c.Journal == "" || !validDigest(c.Lineage) || !validDigest(c.Identity) ||
		!validDigest(c.Scope) || c.Scope == strings.Repeat("0", sha256.Size*2) {
		return errStockApplyConfiguration
	}
	return nil
}

// stockApplyRuntime is the gateway's read-only handle on the operator-managed
// stock-apply journal. It satisfies the advisory veto source and the admin
// view source. Fail closed: a missing or unreadable journal vetoes new stock
// maximum proposals and renders no fabricated operator state.
type stockApplyRuntime struct {
	controller *brokerinput.StockApplyObserver
	scope      [sha256.Size]byte
	config     stockApplyConfiguration
}

// configuredStockApply opens the configured journal exactly like the local
// recovery tooling does. An unreadable journal degrades to the fail-closed
// veto instead of refusing unrelated gateway startup; malformed configuration
// is an operator error and fails before any listener starts.
func configuredStockApply(c *stockApplyConfiguration) (*stockApplyRuntime, func(), error) {
	noop := func() {}
	if c == nil {
		return nil, noop, nil
	}
	if validateStockApplyConfiguration(c) != nil {
		return nil, noop, errStockApplyConfiguration
	}
	raw, err := hex.DecodeString(c.Scope)
	if err != nil {
		return nil, noop, errStockApplyConfiguration
	}
	var scope [sha256.Size]byte
	copy(scope[:], raw)
	runtime := &stockApplyRuntime{scope: scope, config: *c}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	observer, err := brokerinput.OpenStockApplyObserver(ctx, c.Journal, c.Lineage, c.Identity)
	if err != nil {
		log.Print("stock apply journal or binding unavailable; new stock maximum proposals are vetoed and the controller view renders unavailable")
		return runtime, noop, nil
	}
	runtime.controller = observer
	return runtime, noop, nil
}

// A missing mount at cold start is not a permanent veto: subsequent checks
// may observe the exact attested journal when it returns. Never create,
// initialize or rebind a journal, and don't mutate the runtime on a retry.
func (s *stockApplyRuntime) reader(ctx context.Context) (*brokerinput.StockApplyObserver, error) {
	if s == nil {
		return nil, brokerinput.ErrStockApplyJournal
	}
	if s.controller != nil {
		return s.controller, nil
	}
	return brokerinput.OpenStockApplyObserver(ctx, s.config.Journal, s.config.Lineage, s.config.Identity)
}

// AdmitScopeWork implements brokerinput.StockApplyGate for the advisory loop.
// Without the journal there is no verdict to admit work, so it fails closed.
func (s *stockApplyRuntime) AdmitScopeWork(ctx context.Context, scope [sha256.Size]byte, now time.Time) error {
	reader, err := s.reader(ctx)
	if err != nil {
		return err
	}
	return reader.AdmitScopeWork(ctx, scope, now)
}

// StockApplyView implements the admin read-only source. The capability claim
// is the pinned stock interface, which always assesses observe-only, and no
// fresh readback exists here; the view reports durable controller state only.
func (s *stockApplyRuntime) StockApplyView(ctx context.Context) (brokerinput.StockApplyView, error) {
	reader, err := s.reader(ctx)
	if err != nil {
		return brokerinput.StockApplyView{}, err
	}
	return reader.View(ctx, s.scope, brokerinput.StockApplyEvaluation{
		Now:   time.Now().UTC(),
		Claim: brokerinput.StockApplyCapabilityClaim{Interface: brokerinput.StockApplyStockInterface},
	})
}
