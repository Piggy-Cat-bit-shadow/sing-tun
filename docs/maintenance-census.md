# 维护机制台账（sing-tun）

本文件是 `scripts/maintenance-census.py` 与包内 `TestEveryPeriodicMechanismIsRegistered` 共同检查的对象：
包内每一个周期性唤醒、定时器、自有 wheel 回调与读池归还入口都必须在此登记 `路径:行`、它是什么、以及它**怎么结束**。

存在理由：读缓冲池曾长期带着一个在繁忙接口上**永远无法满足**的回收条件（要求设备完全静默），没有任何门禁问过
"这个包里有哪些周期性机制、各自归谁、怎么结束"。读池窗口结算走的不是 `time.*`，而是本包**自有 wheel**
（`goWheelNode.expire`）——只扫 `time.*` 会漏掉这一类，所以 `X.expire = ...` 回调注册也是可扫描形状。
内核有自己的 `maintenance-loop-census.py`；本包此前没有，于是同类缺陷在这里没有门禁。

检查器做两件事：**坐标是否登记**（未登记即报）与**登记是否仍指向机制**（机制被移动即漂移）。

## 自动入口

- `go test .`（含 `-run TestEveryPeriodicMechanismIsRegistered`）——`.github/workflows/test.yml` 的
  `make test` 步骤，push 到 `main`/`dev`、PR 与手动 dispatch 均会执行；该文件对 `docs/maintenance-census.md`
  的纯文档改动也触发（`paths-ignore` 里有显式例外），所以删行/漂移不会被 `**.md` 跳过。
- 本地两向诊断：`python scripts/maintenance-census.py --root .`；自测：`python scripts/maintenance-census.py --selftest`
  （未登记、漂移、干净三种夹具各自断言退出码与诊断文字）。

复跑：

```sh
go test -count=1 -run '^TestEveryPeriodicMechanismIsRegistered$' -v .
python scripts/maintenance-census.py --root .
python scripts/maintenance-census.py --selftest
```

| 坐标 | 机制 | 所有权与结束方式 |
| --- | --- | --- |
| `monitor_darwin_loop.go:213` | Darwin 路由 socket 读错误后的重连退避 `NewTimer` | 单次等待：`done` 关闭（Close）时立即取消，`defer timer.Stop()`；重连失败按 1s 翻倍至 30s 退避；Close join 循环后不留下计时器 |
| `monitor_linux.go:268` | 网络变化轮询的 `NewTimer(minDuration)` | `loopUpdate` 内的退避等待；函数返回时 `defer timer.Stop()`，`timerC` 只在需要时启用 |
| `monitor_shared.go:104` | 网络变化合并的 `AfterFunc(1s)` | 由 `networkUpdateMonitor` 持有；`Close` 时 `Stop()` 并置 nil（见同文件 `checkUpdateTimer` 的清理分支） |
| `stack_go_conn.go:762` | 优雅关闭的 linger `NewTimer` | 单次等待：`finAckedSignal`、`closeSignal` 或计时到；`defer timer.Stop()` |
| `stack_go_io_memory.go:28` | 内存设备的 deadline 计时器创建 | 每个设备一个，`goWaitTimerStop` 在设备关闭时停止；`armWaitDeadline` 只改发布的时刻，不每次新建 |
| `stack_go_memory.go:132` | 读池归还：`goReadSlots.sleep()` | 引擎窗口结算调用（`settleReadWindowIfDue`）；arena 模式 park 区域，非 arena 模式归还缓冲 |
| `stack_go_memory.go:187` | 读池销毁：`goReadSlots.release()` | 引擎退出（`exit`）或读池换尺寸（`configure`）时调用；解除映射并清零计数 |
| `stack_gvisor_tcp_conn.go:319` | gVisor TCP 连接的超时 `AfterFunc` | 由连接持有；连接关闭或重新 arm 时先 `Stop`；回调只关闭取消通道，不持锁 |
| `stack_system.go:444` | 监听重试的单次 `NewTimer(1s)` | `waitSystemListenRetry` 持有；`defer timer.Stop()`，计时到或栈 `ctx` 取消立即返回 |
| `stack_system.go:812` | accept 恢复退避的单次 `NewTimer(acceptRecoveryDelay)` | `recoverListener` 持有；计时到或 `ctx` 取消时停止并返回，`Close` 使恢复循环不再重试 |
| `stack_system_nat.go:71` | `TCPNat` 的流清扫 `NewTicker` | `loopCheckTimeout` 的 goroutine；`defer ticker.Stop()`，`ctx` 取消或 `TCPNat.Close` 关闭 `stop` 即退出；`Close` 等待 `done` |
| `tun_packetflow.go:347` | packet flow 的退避 `NewTimer` | 单次等待：`stopSignal` 或到时；`defer timer.Stop()` |
| `udp_nat_cleanup.go:158` | UDP NAT 清理的 `NewTimer(1h)` | `cleanup` goroutine 持有；`stopUDPNatCleanupTimer` 停止并重置，`defer timer.Stop()`，随栈关闭退出 |

## 自有 wheel 回调（`goWheelNode.expire`，无 `time.*` 构造）

wheel 是引擎自己的定时器轮，节点由引擎 goroutine 推进；引擎退出后 wheel 不再 advance，节点随之作废。以下每条是
回调**注册点**（可扫描形状 `X.expire = ...`），不是重排点。

| 坐标 | 机制 | 所有权与结束方式 |
| --- | --- | --- |
| `stack_go_conn.go:337` | 连接定时器/重传：`fireConnTimer` | 连接持有 `timerNode`；连接关闭走 `wheel.cancel(&conn.timerNode)`（`stack_go_tcp_input.go:1253`、`:1415`），`closeAllFlows` 在引擎退出时覆盖未关闭连接 |
| `stack_go_engine.go:316` | delayed ACK 合并：`drainAckList` | 列表清空后不再重排；`shutdown` 的 `closeAllFlows` 终止全部连接，引擎退出即停轮 |
| `stack_go_engine.go:317` | 重组过期：`expireReassemblyTick` | 逐个过期条目丢弃；`shutdown` 对 `reassemblyEntries` 全部 `discard`，引擎退出即停轮 |
| `stack_go_engine.go:318` | dispatcher flush：`dispatchStage.Flush` | 只重排未完成写入；`shutdown`/`closeAllFlows` 完成后不再排期，引擎退出即停轮 |
| `stack_go_engine.go:321` | 读错误退避：置 `readRetryDue` | 到期后由下一轮读消费或关闭终止；引擎退出即停轮（该节点存在的目的就是不让退避占用引擎 goroutine） |
| `stack_go_engine.go:325` | **读池窗口结算：`expireReadRelease`** | 到窗口边界后置 `readWindowSettlePending`，由循环边界 `settleReadWindowIfDue` 结算；`releaseReadBuffers` 先 `wheel.cancel(&readReleaseNode)`（`stack_go_engine.go:782`），`exit`/`shutdown` 调用它，重配尺寸也走同一释放路径 |
| `stack_go_engine.go:327` | 待回收流：`reapDying` 后重排 | 由 `dyingList` 驱动；`exit` 先 `disarmDyingReap`，处理完 `reapAfterExit` 后不再重排 |

## 检查器不覆盖的部分

- 计时器是否被**正确**使用（周期是否合理、是否漏 `Stop`、wheel 节点是否被取消）：那要靠各自用例与 `-race`；
- 池的水位与回收策略是否正确：读池由 `read_pool_*_test.go` 覆盖；
- 内核侧的周期性机制：在内核仓库的 `maintenance-loop-census.md` 里，不在本文件。
