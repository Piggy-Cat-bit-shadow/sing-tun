//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/nftables"
)

// nftables.Conn.mu only protects one Conn. The pinned library's allocSetID is a package-global
// uint32 incremented without synchronization by AddSet for every anonymous set (ID == 0). Drive
// the real production set constructor from several goroutines and separate Conn values so the
// race detector sees concurrent AddSet calls, without relying on kernel scheduling or namespaces.
func TestR24NFTablesConcurrentAnonymousSetAllocation(t *testing.T) {
	const (
		workers = 8
		rounds  = 128
		total   = workers * rounds
	)
	start := make(chan struct{})
	ids := make(chan uint32, total)
	errorsCh := make(chan error, workers)
	var wait sync.WaitGroup
	for worker := range workers {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			<-start
			for round := range rounds {
				nft, err := nftables.New()
				if err != nil {
					errorsCh <- fmt.Errorf("worker %d round %d: create nftables connection: %w", worker, round, err)
					return
				}
				set, err := nftablesCreateIPConst(
					nft,
					&nftables.Table{Name: "r24race", Family: nftables.TableFamilyINet},
					0,
					"__set%d",
					nftables.TableFamilyIPv4,
					[]netip.Addr{netip.MustParseAddr("192.0.2.1")},
				)
				_ = nft.CloseLasting()
				if err != nil {
					errorsCh <- fmt.Errorf("worker %d round %d: add anonymous set: %w", worker, round, err)
					return
				}
				if set == nil || set.ID == 0 {
					errorsCh <- fmt.Errorf("worker %d round %d: anonymous set has no allocated ID", worker, round)
					return
				}
				ids <- set.ID
			}
		}(worker)
	}
	close(start)
	wait.Wait()
	close(ids)
	close(errorsCh)
	for err := range errorsCh {
		t.Fatal(err)
	}
	seen := make(map[uint32]struct{}, total)
	for id := range ids {
		if _, duplicate := seen[id]; duplicate {
			t.Errorf("duplicate allocated nftables set ID %d", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != total {
		t.Errorf("allocated %d unique set IDs, want %d", len(seen), total)
	}
}
