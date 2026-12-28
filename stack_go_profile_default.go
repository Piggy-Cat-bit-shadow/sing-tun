//go:build !ios

package tun

import "time"

const (
	goReceiveCapacityBase    = 64 << 10
	goReceiveCapacityInitial = 512 << 10
	goReceiveCapacityMax     = 4 << 20
	goTransmitCapacityMax    = 4 << 20
	goEngineBurstBytes       = 1 << 20
	goFlowCapacity           = 16384
	goReceiveBatchMin        = 8
	goReadBatch              = 64
	// goReadBatchFloor is the smallest pool a release leaves behind: enough that the next packet does not allocate,
	// small enough that an idle tunnel keeps a bounded amount of memory.
	goReadBatchFloor         = 4
	goReadBufferIdle         = time.Second
	goDescriptorRingCapacity = 2048
	goReassemblyEntries      = 8
	goSlabPoolLowWater       = 128
)
