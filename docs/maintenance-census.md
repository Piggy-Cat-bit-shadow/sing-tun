# 维护机制台账（sing-tun）

本文件是 `scripts/maintenance-census.py` 检查的对象：包内每一个周期性唤醒、定时器和读池归还入口都必须在此登记
`路径:行`、它是什么、以及它**怎么结束**。

存在理由：读缓冲池曾长期带着一个在繁忙接口上**永远无法满足**的回收条件（要求设备完全静默），没有任何门禁问过
"这个包里有哪些周期性机制、各自归谁、怎么结束"。内核有自己的 `maintenance-loop-census.py`；本包此前没有，于是
同类缺陷在这里没有门禁。检查器只做一件事：**坐标是否登记**。机制被移动即视为漂移。

复跑：

```sh
python scripts/maintenance-census.py --root .
python scripts/maintenance-census.py --selftest   # 未登记 + 漂移各一例，必须 exit 1
```

| 坐标 | 机制 | 所有权与结束方式 |
| --- | --- | --- |
| `monitor_linux.go:268` | 网络变化轮询的 `NewTimer(minDuration)` | `loopUpdate` 内的退避等待；函数返回时 `defer timer.Stop()`，`timerC` 只在需要时启用 |
| `monitor_shared.go:87` | 网络变化合并的 `AfterFunc(1s)` | 由 `networkUpdateMonitor` 持有；`Close` 时 `Stop()` 并置 nil（见同文件 `checkUpdateTimer` 的清理分支） |
| `stack_go_conn.go:750` | 优雅关闭的 linger `NewTimer` | 单次等待：`finAckedSignal`、`closeSignal` 或计时到；`defer timer.Stop()` |
| `stack_go_io_memory.go:27` | 内存设备的 deadline 计时器创建 | 每个设备一个，`goWaitTimerStop` 在设备关闭时停止；`armWaitDeadline` 只改发布的时刻，不每次新建 |
| `stack_go_memory.go:112` | 读池归还：`goReadSlots.sleep()` | 引擎窗口结算调用（`settleReadWindowIfDue`）；arena 模式 park 区域，非 arena 模式归还缓冲 |
| `stack_go_memory.go:147` | 读池销毁：`goReadSlots.release()` | 引擎退出（`exit`）或读池换尺寸（`configure`）时调用；解除映射并清零计数 |
| `stack_gvisor_tcp_conn.go:319` | gVisor TCP 连接的超时 `AfterFunc` | 由连接持有；连接关闭或重新 arm 时先 `Stop`；回调只关闭取消通道，不持锁 |
| `stack_system_nat.go:48` | `TCPNat` 的流清扫 `NewTicker` | `loopCheckTimeout` 的 goroutine；`defer ticker.Stop()`，`ctx` 取消即退出 |
| `tun_packetflow.go:347` | packet flow 的退避 `NewTimer` | 单次等待：`stopSignal` 或到时；`defer timer.Stop()` |
| `udp_nat_cleanup.go:158` | UDP NAT 清理的 `NewTimer(1h)` | `cleanup` goroutine 持有；`stopUDPNatCleanupTimer` 停止并重置，`defer timer.Stop()`，随栈关闭退出 |

## 检查器不覆盖的部分

- 计时器是否被**正确**使用（周期是否合理、是否漏 `Stop`）：那要靠各自用例与 `-race`；
- 池的水位与回收策略是否正确：读池由 `read_pool_*_test.go` 覆盖；
- 内核侧的周期性机制：在内核仓库的 `maintenance-loop-census.md` 里，不在本文件。
