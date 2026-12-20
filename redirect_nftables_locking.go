//go:build linux

package tun

import (
	"sync"

	"github.com/sagernet/nftables"
)

// nftablesSetAllocationLock protects the package-level allocSetID in
// github.com/sagernet/nftables set.go. Conn.mu only protects one connection, while allocSetID is
// shared by every Conn in the process, so two independent AutoRedirect instances constructing
// anonymous sets at the same time race on that counter. Keep all sing-tun calls that can allocate
// a set ID behind one process-wide lock; sets with an explicit ID never touch the global.
var nftablesSetAllocationLock sync.Mutex

func nftablesAddSet(nft *nftables.Conn, set *nftables.Set, elements []nftables.SetElement) error {
	if set.ID != 0 {
		return nft.AddSet(set, elements)
	}
	nftablesSetAllocationLock.Lock()
	defer nftablesSetAllocationLock.Unlock()
	return nft.AddSet(set, elements)
}
