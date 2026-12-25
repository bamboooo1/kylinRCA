# W7 IPC 发送对照（#79 第一阶段）

基准为 `7bae4d0`，候选为本分支发送改动。WSL2 x86_64，Ubuntu，内核 6.18.33.2-microsoft-standard-WSL2，8 个逻辑 CPU，两个完整构建均设置 `-DCMAKE_CXX_FLAGS=-O2`。

## 固定报告

旧实现每个请求拼接整份报告，再逐字节删除排版换行。现在用 sendmsg 引用快照，单行正文不分配等长临时字符串。仍检查 LF，有排版换行时保留原清理行为。Markdown 沿用原渲染器。没有更改分析、发布、错误码和收发期限。仍然存在内核拷贝和单接待线程排队。

测试进程链接正式 Socket 服务，固定 8 MiB 载荷，线响应 8388661 字节。每轮预热 5 次，随后每 50 ms 建立新连接查询一次，共 100 次，全部逐字节匹配。下表取[三轮记录](w7-ipc.jsonl)各指标的中位数。CPU 为服务进程 /proc 计时差除以墙钟时间，单核为 100%。RSS 为每次接收后按 statm 采样的均值，不能捕获瞬时分配峰值。延迟按最近秩统计，覆盖连接到读完 EOF，不含 CLI 启动及 JSON 解析。

| 版本 | CPU % | RSS KiB | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|---:|---:|
| 基准 | 15.11 | 29276 | 10.68 | 12.37 | 15.81 |
| 候选 | 7.46 | 12896 | 5.91 | 6.86 | 7.14 |

两个构建均需编译 kylinrca_daemon_fixture。复测时固定机器和编译参数。

```bash
python3 -B scripts/benchmark_socket.py "$BEFORE_BUILD" "$AFTER_BUILD" socket.jsonl
ctest --test-dir "$AFTER_BUILD" --output-on-failure
sudo python3 -B scripts/check_daemon.py --build "$AFTER_BUILD" --suite shutdown
```

## 安装版与回归

WSL 使用 service.py install --root 离线安装到 /tmp/k79-stage，再通过临时 systemd 单元 krca79-stage 运行该目录的程序、模块配置及探针，单独指定 Socket。第一次启动命令路径展开错误，MainPID 为 0，结果作废。修正绝对路径后独立重测。保持系统原服务不变。

```bash
sudo python3 -B scripts/check_ipc.py --client /tmp/k79-stage/usr/local/bin/kylinrca_client   --socket /tmp/k79-stage/ipc.sock --rounds 250
```

五模块开启，PID 24757，started_ns 21532816561440，InvocationID 4f3700a5aa6b4e23a4d13653a24d1508，NRestarts 0。窗口从 3 推进到 12。1000/1000 成功，以下为实际 CLI 延迟，包含进程启动。原始本地记录在 /tmp/k79-stage/ipc/，验证完成后已停止临时服务。

| 命令 | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|
| status | 3.09 | 4.38 | 4.96 |
| top | 2.94 | 3.81 | 4.33 |
| report | 11.65 | 16.78 | 20.14 |
| report --format markdown | 3.11 | 4.08 | 5.03 |

完整 CTest 35/35，含大报告、排版换行、慢读期间发布、异常断开及 JSON/Markdown 一致性。#61 停机专项 14/14（/tmp/k79shutdown/results.json）。以上结果只适用于本机，Pi 长稳及最终双平台报告另行验收。
