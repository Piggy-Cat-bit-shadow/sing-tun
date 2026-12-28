package tun

import "time"

const (
	goReceiveCapacityBase    = 32 << 10
	goReceiveCapacityInitial = 32 << 10
	goReceiveCapacityMax     = 256 << 10
	goTransmitCapacityMax    = 512 << 10
	goEngineBurstBytes       = 256 << 10
	goFlowCapacity           = 1024
	goReceiveBatchMin        = 4
	goReadBatch              = 32
	// goReadBatchFloor is the smallest pool a release leaves behind: enough that the next packet does not allocate,
	// small enough that an idle tunnel keeps a bounded amount of memory.
	goReadBatchFloor         = 4
	goReadBufferIdle         = 250 * time.Millisecond
	goDescriptorRingCapacity = 512
	goReassemblyEntries      = 4
	goSlabPoolLowWater       = 8
)
