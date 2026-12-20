package tun

// Round 24 timer-wheel boundary attack.
//
// goWheel is a two-level timer wheel with a 1 ms tick, 128 level-0 slots and 64 level-1
// blocks. schedule() files a node at max(deadlineTick, currentTick+1): a freshly scheduled
// node must not run inside the tick that is already being processed. advance() re-files the
// level-1 slot and the overflow list when the tick reaches a block/rotation boundary and
// only THEN fires the level-0 slot of that boundary tick. A node whose deadline is exactly
// on a 128-tick block boundary (or the 8192-tick rotation boundary) was re-filed using the
// same currentTick+1 floor, so it missed the slot about to be fired and ran one tick late.

import (
	"math/rand"
	"testing"
)

type wheelRound24Node struct {
	goWheelNode
	id       int
	deadline int64
}

func TestRound24WheelFiresDeadlinesAtBlockBoundaries(t *testing.T) {
	for _, ticks := range []int64{2, 64, 127, 128, 129, 256, 8191, 8192, 8193} {
		var wheel goWheel
		firedAt := int64(-1)
		node := &wheelRound24Node{deadline: ticks * goWheelTick}
		node.expire = func(now int64) { firedAt = now / goWheelTick }
		wheel.schedule(&node.goWheelNode, node.deadline)
		wheel.advance(node.deadline)
		if firedAt != ticks {
			t.Errorf("deadline tick %d fired at tick %d (currentTick %d), want the deadline tick", ticks, firedAt, wheel.currentTick)
		}
	}
}

func TestRound24WheelFiresOverflowAtRotationBoundary(t *testing.T) {
	var wheel goWheel
	firedAt := int64(-1)
	node := &wheelRound24Node{deadline: goWheelRotationTicks * goWheelTick}
	node.expire = func(now int64) { firedAt = now / goWheelTick }
	wheel.schedule(&node.goWheelNode, node.deadline)
	if wheel.level1Count != 0 || wheel.overflow == nil {
		t.Fatalf("deadline at one rotation is not in overflow (level1=%d overflow=%v)", wheel.level1Count, wheel.overflow != nil)
	}
	wheel.advance(node.deadline)
	if firedAt != goWheelRotationTicks {
		t.Fatalf("rotation-boundary deadline fired at tick %d, want %d", firedAt, goWheelRotationTicks)
	}
}

// TestRound24WheelModelKeepsEveryScheduledDeadline checks the wheel against its contract:
// after advance(now) no scheduled node may have a deadline at or before now, and
// nextDeadline never names an instant before now.
func TestRound24WheelModelKeepsEveryScheduledDeadline(t *testing.T) {
	for seed := int64(0); seed < 8; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var wheel goWheel
		now := int64(rng.Intn(500000)+1) * goWheelTick
		wheel.currentTick = now / goWheelTick
		nodes := make([]*wheelRound24Node, 0, 64)
		var expired int64
		for index := 0; index < 64; index++ {
			node := &wheelRound24Node{id: index}
			node.expire = func(int64) { expired++ }
			nodes = append(nodes, node)
		}
		for step := 0; step < 500; step++ {
			switch rng.Intn(6) {
			case 0, 1:
				node := nodes[rng.Intn(len(nodes))]
				if node.slot == nil {
					node.deadline = now + int64(rng.Intn(60000)+1)*goWheelTick
					wheel.schedule(&node.goWheelNode, node.deadline)
				}
			case 2, 3, 4:
				now += int64(rng.Intn(500)+1) * goWheelTick
				wheel.advance(now)
			case 5:
				node := nodes[rng.Intn(len(nodes))]
				wheel.cancel(&node.goWheelNode)
			}
			for _, node := range nodes {
				if node.slot != nil && node.deadline <= now {
					t.Fatalf("seed %d step %d nowTick %d currentTick %d: node %d deadline %d is overdue",
						seed, step, now/goWheelTick, wheel.currentTick, node.id, node.deadline/goWheelTick)
				}
			}
			if next, scheduled := wheel.nextDeadline(); scheduled && next < now/goWheelTick {
				t.Fatalf("seed %d step %d nowTick %d: nextDeadline %d is in the past", seed, step, now/goWheelTick, next)
			}
		}
		_ = expired
	}
}
