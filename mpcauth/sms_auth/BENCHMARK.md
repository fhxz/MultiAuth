# SMS 实验测量与回归（阶段 6）

测量入口为 `python3 -m sms_auth.benchmark`，等价脚本为
`bash scripts/local_sms_benchmark.sh`。它启动独立网关与 N 个节点进程，由实验操作者
运行客户端和独立收件人模拟器。只收集节点的公开测量文件，不读取节点认证份额。

## 运行

先重建加入测量点的原生后端：

```bash
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 -j2

# 初次检查：每组一轮，无预热。不能据此声称统计显著性。
bash scripts/local_sms_benchmark.sh --parties 2 3 4 --repetitions 1 --warmup 0 \
  --output-dir /tmp/sms-benchmark-check

# 正式重复实验示例：每组先预热一轮，再测十轮
bash scripts/local_sms_benchmark.sh --parties 2 3 4 --repetitions 10 --warmup 1 \
  --output-dir /tmp/sms-benchmark-repeat

# 失败/重放场景也走真实协议，不伪造认证成功或失败
bash scripts/local_sms_benchmark.sh --parties 2 --repetitions 2 --warmup 0 \
  --scenarios wrong_response replay --output-dir /tmp/sms-benchmark-negative

# 中止场景：完整预置后停止一个节点，等待其余节点中止
bash scripts/local_sms_benchmark.sh --parties 2 --repetitions 1 --warmup 0 \
  --scenarios missing_node --timeout 3 --output-dir /tmp/sms-benchmark-abort
```

输出目录必须不存在；重复执行创建新目录。默认每组预热 1 轮、正式 3 轮，默认只跑
`success`。预热也是完整认证，每轮始终使用全新挑战、TLS 会话及 MPC 预处理。
`--timeout` 是节点操作期限，不是整套实验期限；短至 3 秒仅适合上面的缺少节点用例。
完整投递保留默认 600 秒。支持既有 `--base-port`、`--service-base-port`、
`--emp-base-port`、`--gateway-port`、`--spdz-home`；端口占用时失败，不终止其他进程。

首次编译、实验服务启动及证书/份额预置在采样前执行并单独记录。后续采样使用已准备
的编译缓存，但不会复用认证轮次、TLS 密钥或 EMP/MASCOT 预处理数据。
一台机器上串行运行不同 N 和不同轮次；参与方之间仍是真实并行独立进程。

## 输出

| 文件 | 内容 |
| --- | --- |
| `environment.json` | UTC 时间、系统/Python/OpenSSL/CPU、源码哈希、Git 提交和脏状态、实验边界 |
| `parties-N/setup.json` | 预置、服务启动、MASCOT 编译或缓存检查耗时，原生程序和运行时哈希 |
| `sample-N-NNNN.json` | 一轮公开结果、客户端计时、节点数字指标和完整性标记；每轮立即保存 |
| `samples.csv` | 包含预热、失败及成功的逐轮平面表；未测量项为空，不填零 |
| `summary.json` | 按 N/场景统计次数、期望行为失败率、认证接受率，以及成功样本性能分布 |
| `parties-N/metrics/node-i/*.json` | 每次 RPC 的节点数字统计，不含秘密请求/响应值 |
| `parties-N/gateway-metrics/*.json` | 网关对公开请求编号的解析/存储耗时 |

`parties-N` 同时包含实验私钥、初始化份额、模拟收件箱及收件人文件，是可信实验
操作者的材料。**分享结果时只导出公开报告，不分享整个实验根目录。** 文件使用 0600，
新建实验目录使用 0700。指标不影响认证消息格式，未启用测量的节点默认不输出这些文件。
手动部署可使用 `sms_auth.server --metrics-dir <本节点目录>` 和网关的同名选项。

## 时间口径

| 指标 | 解释 |
| --- | --- |
| `client.inspect.seconds` | 全体节点配置检查，含 RPC 连接建立 |
| `client.challenge.seconds` | 全体秘密挑战准备，包括预处理、在线 HMAC、持久化和同步 |
| `client.delivery.seconds` | 秘密格式化、真实联合 TLS、收发及回执校验的客户端墙钟时间 |
| `client.recipient_simulation.seconds` | 独立本地收件人工具启动、读取短信、生成用户输入文件 |
| `client.verification.seconds` | 用户计算响应、客户端再次检查及全体响应验证 |
| `client.end_to_end.seconds` | 从初次检查到本轮结束的墙钟时间，包括收件人模拟 |
| `client.automated_without_recipient.seconds` | 上述墙钟减去收件人模拟时间；仍包含预处理，不能称为纯在线时间 |
| `human_input_seconds` | 始终 null；没有实测人工阅读/输入，不能用本地文件读取代替人工耗时 |
| `node_max_sum.sms.*.seconds` | 每节点某阶段的累计耗时，再取全体最大值 |
| `node_max_sum.emp.setup.seconds` | EMP 对象初始化，独立于后续两个预处理阶段 |
| `node_max_sum.emp.preprocess_independent.seconds` | 原生 `function_independent()` 的实际耗时 |
| `node_max_sum.emp.preprocess_dependent.seconds` | 原生 `function_dependent()` 的实际耗时 |
| `node_max_sum.emp.online.seconds` | 原生 `online()` 的实际耗时，包含此阶段通信/等待 |
| `node_max_sum.emp.transport.seconds` | 每次原生传输对象生命周期，包含连接、同步及上述阶段，是包容性指标 |
| `node_max_sum.mascot.online.seconds` / `preprocess.seconds` | MP-SPDZ 单线程分解报告；不将包含预处理的 `Time =` 当成纯在线时间 |
| `gateway.parse_seconds` / `store_seconds` | 网关收到完整 body 后的解析、校验/SQLite 提交耗时 |

`sms.*` 进一步区分请求构造、TLS 握手、写入、读取、关闭、回执秘密比较及布尔结果公开。
这些指标和 EMP/MASCOT 指标是嵌套关系，不应全部相加。网关计时不包含网络等待和
TLS 解密；客户端的 TLS read 包括等待、通信和 MPC 解密，不能据此推导单纯网络 RTT。

时间聚合取**每节点累计后最大值**，而不是相加并行节点耗时。该值是本地工作量统计，
不是不同阶段的严格关键路径重建。评估端到端延迟应直接使用客户端墙钟。
只分开报告 EMP 与 MASCOT 在线时间，不将二者的局部最大值之和宣称为实测协议在线延迟。
测量本身存在开销：节点写独立指标文件，原生后端输出阶段统计，MASCOT 使用 `-v`
读取运行时分解。正式对比应统一是否启用这些统计；不要混合启用/关闭统计的样本。

### 分开统计离线类计算与在线计算

2026-11-16 起，启用 `TLS_SMPC_METRICS=1` 的原生程序在 setup、两个预处理阶段、
online 结束时做全体同步，再停止该阶段计时。此前快节点可能在 online 中等待慢节点
完成 function_dependent，因而各节点的在线统计明显不同。旧样本不可通过简单减法
修复；需重建对应 N 的二进制并重新测量。所有节点必须一致启用测量。
同步等待及其少量消息计入刚结束的阶段，属于测量模式开销；未启用测量时不加同步。

```bash
cmake --build build --target tls_smpc_native_3 -j2
python3 -m sms_auth.benchmark --parties 3 --repetitions 1 --warmup 0 \
  --output-dir /tmp/sms-phase-check
python3 -m sms_auth.profile --sample /tmp/sms-phase-check/sample-3-0000.json \
  --output-dir /tmp/sms-phase-profile
```

分析器只读取该样本的节点数字指标，以及 native 任务的公开 started/result/计时日志，
不读取手机号、API key、挑战或密钥份额。输出 `profile.json` 和 `operations.csv`，
包括每节点分解、逐操作 AND 门数、离线/在线/其他时间和业务阶段汇总。
缺少任一节点、原生阶段同步标记或完整操作统计时拒绝给出完整分解。

为使列可以相加，分析器选取本地 MPC 子进程累计时间最大的**同一个节点**作参考：

- 离线类时间 = EMP setup + function_independent + function_dependent + MASCOT preprocessing。
- MPC 在线时间 = EMP online + MASCOT online。
- 子进程其他时间 = 子进程墙钟减上述两项，包括传输建连、阶段外同步、初始化与清理等。
- 流程其他时间 = 客户端端到端减参考节点的 MPC 子进程总时间，包括 Python 电路计划、
  RPC、控制流程、持久化、网关等待、收件人模拟等；不是纯 CPU 时间。

不相加三个节点的并行时间，也不拼接来自不同节点的各阶段最大值。三个节点的完整
分解同时保留，便于检查阶段偏差。原有 `node_max_sum.*` 单指标仍可作诊断，不能据此
构造可以相加的端到端分解。

这里仅是**请求内执行的计算阶段分类**。当前并未实现提前生成、保存并一次性消费
预处理材料的完整运行路径；部分电路还依赖握手后才得到的公开值。不能用端到端减
离线类时间声称已测得提前预处理系统的真实在线延迟，也不能用扣除握手模拟持久 TLS。
三方分析结果及论文口径核对见 [PHASE_ANALYSIS.md](PHASE_ANALYSIS.md)。

挑战 HMAC 现另有真实提前预处理演示，见 [OFFLINE_EXECUTION_PLAN.md](OFFLINE_EXECUTION_PLAN.md)。
它使用独立报告 schema，材料保存在待消费工作进程内。其 native `transport` 生命周期
包含 READY 等待时间，因此不能用上述短生命周期进程统计公式分析它；应使用演示
直接测量的 `offline_prepare_wall_seconds` / `online_challenge_wall_seconds`。
常规 benchmark 的默认路径未接入该演示，仍是现场预处理基线。

若要分别测量用户注册、请求前的真实离线准备、请求到最终结果的完整在线认证，使用
`python3 -m sms_auth.three_stage_benchmark --parties 3 --output-dir /tmp/sms-three-stages`。
该入口通过常驻节点的 mTLS RPC 完成操作；完整定义见
[THREE_STAGE_BENCHMARK.md](THREE_STAGE_BENCHMARK.md)。v2 已将注册/认证的整个 TLS
握手前移并保留真实连接，认证还前移挑战 HMAC；应用记录和格式化预处理仍计入在线。

## 通信口径

| 指标 | 计数位置与边界 |
| --- | --- |
| `node_sum.emp.transport.sent_bytes` | EMP `NetIOMP`/`IOChannel` 发送计数，两组通道求和；全节点发送一次计数 |
| `node_sum.emp.<阶段>.sent_bytes` | 对应原生调用前后计数差，已包含在 transport 总量中，不能重复加到总量 |
| `node_sum.control.sent_bytes` | 节点公共控制帧，含四字节帧长度，不含普通 mTLS 握手/记录开销 |
| `node_sum.control.received_bytes` | 接收侧核对指标；不要再加到发送总量中重复计数 |
| `node_sum.mascot.sent_bytes_reported` | 每节点 `Data sent = ... MB` × 1,000,000，源自运行时舍入报告；忽略 Global 行，避免重复计算 |
| `node_sum.gateway.tls_sent_bytes` / `tls_received_bytes` | 只有 relay 统计外部网关 TLS 记录，含记录头/认证标签和握手记录，不含 TCP/IP |
| `client_rpc.sent_bytes` / `received_bytes` | 客户端实际 RPC 帧长度，含四字节帧头；不含普通 mTLS 握手/记录开销 |

这是真实发送数据的分层计数，**不是完整网卡流量**。EMP 统计普通 TLS 之上的
应用数据，MASCOT 是其运行时计数；它们的精度和层次不同。报告故意不生成一个
看似精确的“全协议网络总字节数”。需要 WAN 或实际线缆流量时另做抓包/网络实验。
失败进程可能缺少最终统计，保留已得到的部分数据并标记测量不完整。

## 分布与失败定义

- 预热样本完整保留，但不进入正式次数或耗时分布。
- 耗时分布只包含 `success` 场景中认证成功、预期行为成立、测量完整的样本。
  输出 n、均值、中位数、最近秩 P95、样本标准差、最小/最大值；n=1 的标准差为 null。
- `expectation_failure_rate` 是行为不符合场景预期的比例；负例正确拒绝不算实验失败。
- `authentication_acceptance_rate` 是目标尝试被接受的比例；重放场景统计第二次尝试。
- `wrong_response` 使用收到的挑战改动一字节后计算响应；所有节点应一致拒绝。
- `replay` 先完成正确认证，再提交同一响应；必须获得全体节点的重放拒绝记录，
  单纯连接失败不能被报告为重放防护通过。
- `missing_node` 停止一个节点后发起挑战，其余节点必须记录中止；仅客户端连接失败
  不足以判通过。此类样本预期为部分测量，不进入性能分布。
- `measurement_complete=false` 不等于认证失败。认证可能成功，但旧二进制缺少测量点、
  MASCOT 输出格式不匹配或指标缺失，都会使其不能进入性能汇总。

正常完成且所有预期行为/所需统计完整时退出 0；测试失败或完整样本缺失统计时退出 2；
中断退出 130。初始化失败不伪造数据；中断前已经保存的逐轮 JSON 保留。中断时不保证
最终 CSV/summary 已生成，也不保证已有节点状态可重用；重新实验请使用新目录。

## 统一回归入口

```bash
# 离线：字段电路、轮次、私有输出契约、统计解析/汇总
python3 -m sms_auth.regression --suite offline --output-dir /tmp/sms-regression-offline

# 独立网关和节点网络测试
python3 -m sms_auth.regression --suite network --output-dir /tmp/sms-regression-network

# 真实 2/3/4 方 MPC 挑战及定向私有输出
python3 -m sms_auth.regression --suite native --output-dir /tmp/sms-regression-native

# 真实 2/3/4 方认证、错误响应、回执、重放及独立进程演示
python3 -m sms_auth.regression --suite delivery --output-dir /tmp/sms-regression-delivery

# 顺序执行上述全部测试，耗时较长
python3 -m sms_auth.regression --suite all --output-dir /tmp/sms-regression-all
```

每套测试保存退出码、墙钟时间和私有测试日志。基准性能数据与回归测试耗时分开；
不能把运行大量错误用例的 unittest 总时间当作认证性能。

## 与另外两种认证方式对比

本次实现 SMS 测量入口，不虚构生物认证和长密钥的性能数据。汇总三者时采用同样的
外层墙钟边界：预置/编译、因子准备、验证、通信、用户输入分别记录；明确各协议是否
包含预处理。SMS 的因子准备包括挑战和网关投递，另两种方案没有的阶段应写“不适用”，
不能把其时间隐含排除后直接宣称整个协议更快。运行环境、N、网络配置和并发度应一致。

阶段 6 的测量与回归工具已实现。正式论文结果仍需按选定轮数运行、检查失败及分布、
统一其他认证方式的测量边界后再形成结论。当前仍是 TLS 1.2 改编、独立模拟网关、离线
份额预置，以及未提供完整跨调用恶意输入一致性证明的功能实验。
