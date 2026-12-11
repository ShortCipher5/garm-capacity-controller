//go:build linux

package admission

import (
	"errors"
	"fmt"
	"testing"
)

func TestSiblingPoolRegistrationPreservesAuthorityAndOriginalReceipts(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprintf("scoped_first_%t", first), func(t *testing.T) {
			ctx := t.Context()
			s, in, conn := tier2MembershipFixture(t, true)
			e := in.Link.Enrollment
			pin := Tier2StockStageTargetPin{HostID: e.HostID, CredentialRef: conn.CredentialRef, Endpoint: conn.Endpoint, Project: conn.Project, StoragePool: "runner-pool", DaemonSPKISHA256: conn.ServerKeySHA256}
			base := StockRouteSource{Stock: in.Link.Stock, Controller: "b41d1070-c89e-4045-a783-d73fd622ad77", Protocol: "stock-disabled-repository-pool-v1", TemplateID: 1, MaxRunners: 1, PoolIdentity: e.ScopeSHA256}
			route := base
			route.StockRouteScope = "d41d1070-c89e-4045-a783-d73fd622ad77"
			route.Stock.PoolID = "a41d1070-c89e-4045-a783-d73fd622ad77"
			route.Stock.StageID = "e41d1070-c89e-4045-a783-d73fd622ad77"
			prepare := func(x StockRouteSource) StockRouteActivationPin {
				var h StockRepositoryDormantLink
				var err error
				if x.StockRouteScope != "" {
					h, err = s.StageStockPoolLink(ctx, pin, e, x, "reviewed separate pool", s.now())
				} else {
					h, err = s.StageStockRepositoryLink(ctx, pin, e, x.Stock.RepositoryID, x.Stock.PoolID, x.Stock.ProviderName, "reviewed original", s.now())
				}
				if err != nil {
					t.Fatal("stage", err)
				}
				v, err := s.ReviewNewStockRoute(ctx, pin, e, x, s.now())
				if err != nil {
					t.Fatal("review", err)
				}
				policy, err := s.BrokerPolicy(ctx)
				if err != nil {
					t.Fatal(err)
				}
				out, err := s.PrepareNewStockRoute(ctx, pin, e, x, s.now(), policy.Revision, h.Revision, v.ReviewSHA256, "prepare reviewed route")
				if err != nil {
					t.Fatal("prepare", err)
				}
				if x.StockRouteScope != "" {
					retry, err := s.PrepareNewStockRoute(ctx, pin, e, x, s.now(), policy.Revision, h.Revision, v.ReviewSHA256, "prepare reviewed route")
					if err != nil || retry != out {
						t.Fatal("unstable scoped receipt", err)
					}
					altered := x
					altered.Stock.StageID = base.Stock.StageID
					if _, err := s.PrepareNewStockRoute(ctx, pin, e, altered, s.now(), policy.Revision, h.Revision, v.ReviewSHA256, "prepare reviewed route"); !errors.Is(err, ErrBrokerConflict) {
						t.Fatal("substituted original stage", err)
					}
				}
				return out
			}
			var original, sibling StockRouteActivationPin
			if first {
				sibling = prepare(route)
				original = prepare(base)
			} else {
				original = prepare(base)
				sibling = prepare(route)
			}
			a, err := s.PreparedStockRoute(ctx, base.Stock.RepositoryID)
			if err != nil || a != original {
				t.Fatal("legacy lookup", a, err)
			}
			b, err := s.PreparedStockPoolRoute(ctx, route.Stock.RepositoryID, route.Stock.PoolID, route.StockRouteScope)
			if err != nil || b != sibling || a == b {
				t.Fatal("independent receipt", b, err)
			}
			if _, err := s.PreparedStockPoolRoute(ctx, route.Stock.RepositoryID, base.Stock.PoolID, route.StockRouteScope); err == nil {
				t.Fatal("sibling recipe recovered legacy receipt")
			}
			foreign := route
			foreign.StockRouteScope = "b31d1070-c89e-4045-a783-d73fd622ad77"
			foreign.Stock.StageID = "b51d1070-c89e-4045-a783-d73fd622ad77"
			foreign.Stock.PoolID = "b61d1070-c89e-4045-a783-d73fd622ad77"
			foreign.Stock.RegistrationID = "b71d1070-c89e-4045-a783-d73fd622ad77"
			held, err := s.StageStockPoolLink(ctx, pin, e, foreign, "different origin", s.now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReviewNewStockRoute(ctx, pin, e, foreign, s.now()); !errors.Is(err, ErrBrokerConflict) {
				t.Fatalf("cross-registration sibling accepted: %v", err)
			}
			if err := s.WithdrawStockPoolDormantLink(ctx, foreign.Stock.RepositoryID, route.Stock.PoolID, foreign.StockRouteScope, held.Revision, "withdraw held pool"); err == nil {
				t.Fatal("wrong pool withdrawn")
			}
			if err := s.WithdrawStockPoolDormantLink(ctx, foreign.Stock.RepositoryID, foreign.Stock.PoolID, foreign.StockRouteScope, held.Revision, "withdraw held pool"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.StageStockPoolLink(ctx, pin, e, foreign, "different origin", s.now()); !errors.Is(err, ErrBrokerConflict) {
				t.Fatalf("withdrawn hold revived: %v", err)
			}
			policy, err := s.BrokerPolicy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(policy.Repositories) != 1 || len(policy.Repositories[0].Pools) != 2 || policy.Repositories[0].MaxRunners != 0 {
				t.Fatal("unexpected held policy", policy)
			}
			policy.Repositories[0].Pools = policy.Repositories[0].Pools[:1]
			if err := s.ReplaceBrokerPolicy(ctx, policy); err == nil {
				t.Fatal("generic policy removed a protected pool")
			}
			if !s.StockRepositoryPolicyLinked(ctx, base.Stock.RepositoryID, base.Stock.PoolID, base.Stock.ProviderName) || !s.StockRepositoryPolicyLinked(ctx, route.Stock.RepositoryID, route.Stock.PoolID, route.Stock.ProviderName) {
				t.Fatal("durable links missing")
			}
		})
	}
}
