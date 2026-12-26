# SMS 离线握手、完整注册与在线认证（v2）

本文件记录旧 RPC 基线。新有限进程原型、真实持久 TLS 和应用电路离线预处理见
[PROTOTYPE.md](PROTOTYPE.md)，入口是 `sms_auth.prototype_benchmark`。

```bash
python3 -m sms_auth.three_stage_benchmark --parties 3 \
  --output-dir /tmp/sms-offline-tls
```

输出目录必须不存在；人数匹配现有 2/3/4 方原生后端。v2 实际执行两次不同轮次的
短信验证：第一次确认注册，第二次认证已注册用户。每轮三方联合发送一条短信。

| 指标 | 计时范围 |
| --- | --- |
| `registration_offline_seconds` | 在提交手机号前完成真实 TLS-in-SMPC 握手，三方全部 READY |
| `registration_seconds` | 提交手机号份额、联合生成和投递验证码、模拟用户接收和返回响应、三方验证、注册确认落盘、客户端收到全部 `registered` |
| `offline_prepare_seconds` | 为后续独立认证轮次准备挑战 HMAC 并完成新的 TLS 握手 |
| `online_auth_seconds` | 认证请求、消费挑战材料、使用已建立 TLS 投递、用户响应、联合验证、客户端收到全部 `authenticated` |

注册在线时间包含挑战 HMAC 的现场预处理；认证提前准备该部分。因此两个在线阶段
的工作量不同。注册前 TLS 准备另列，未隐藏在部署初始化中；若研究从零开始的总工作量，
需同时报告它。默认 READY 后等待 1 秒，这个空闲间隔不计入各阶段。部署、编译检查、
证书生成、服务启动和重放负例不计入成功操作计时。

## 离线的准确含义

本次实现是**提前建立真实 TLS 连接**：ECDHE、密钥派生、Finished 计算/验证全部在
`prepare_tls` RPC 内完成。它会联系网关，保留三方控制连接、网关连接、密钥份额和
TLS 记录序号。在线投递接管同一个 `TLSSession`，不导出明文密钥、不重新握手。
这不同于论文的输入无关 MPC 预处理，也不是多次短信复用一个持久 TLS 会话：
当前一个连接只供一个绑定轮次投递，投递后按现有协议关闭。

公共接口为 `tls_smpc.PreparedTLSSession(request, local, backend)`，调用 `prepare()`、
`require_ready(request)`、`take(request)` 和 `cancel()`。人数来自 request.cluster，
后端必须实际支持该 N。`take` 只转移一次所有权，失败的消费不能重试；准备失败、
超时或取消均不能回退到普通 TLS。SMS 每节点只保留一个连接，默认 READY 后 300 秒
未消费自动中止。工作进程必须存活，不支持落盘连接或跨重启恢复。

应用数据的 AES-GCM、HTTP 格式化、回执校验和关闭记录仍在在线阶段现场预处理。
所以这次改造并不保证达到论文在线秒数。网关若提前关闭空闲连接，在线操作失败，
必须以新轮次重新准备。测试网关配置的请求超时为 600 秒。

## 注册状态与接口复用

状态：不存在 → `pending_registration` → `registered`。

- `stage_registration` / `register` RPC 只暂存份额，返回 `registration_pending`。
- `Client.register(username, phone, round_id)` 暂存后调用现有 `send_challenge`，返回投递信息。
- 用户取得 C 后调用同一个 `Client.respond`：按原有公式计算各节点的 Ri，并调用
  `verify_response`。全体接受时服务器先保存验证结果，再发布注册确认标记，返回
  `registered` / `registration_complete=true`，不是登录成功。
- 已注册用户的新轮次沿用这些发送和验证接口，返回 `authenticated`。
- 错误响应、未投递、缺少预建连接和重放不会确认注册。失败验证轮次已消费；仍待确认的
  用户可用新轮次重新准备连接，再调用 `send-challenge` 和 `respond`，不覆盖原份额。
- 新 v2 用户强制使用预建 TLS；旧 v1 dealer 用户保留原基线行为，不能当作完成注册确认。

本实验仍使用独立模拟网关与自动收件人，`phone_ownership_verified=false`、
`human_input_seconds=null`。`registered` 表示通过了模拟短信确认，不证明真实运营商
手机号所有权。不包含跨节点故障的原子提交/自动恢复；客户端只有收到全体一致的结果
才报告完成。公开日志不包含手机号份额、验证码或节点专属响应。

## 手动运行

部署时用 `sms_auth.provision --output-dir ... --username alice --parties 3 --defer-registration`
创建没有用户 profile 的环境；网关和节点启动方法见 README。客户端所有命令都带
`--config /path/to/client/client.json --username alice`，下列 round-id 为同一个新鲜 64 位
十六进制串，不可复用历史值。

```text
prepare-tls --round-id <注册轮次>           # 离线，未知用户也可预建连接
register --round-id <注册轮次> --phone-file <手机号文件>
respond --round-id <注册轮次> --challenge-file <收件人验证码文件>

prepare-challenge --round-id <新认证轮次>   # 离线 HMAC，可选
prepare-tls --round-id <新认证轮次>         # 离线握手，必须
begin-prepared-challenge --round-id <新认证轮次>
deliver-challenge --round-id <新认证轮次>
respond --round-id <新认证轮次> --challenge-file <收件人验证码文件>
```

不提前准备 HMAC 时，用 `send-challenge --round-id ...` 替代 begin/deliver 两步；
该调用在线生成挑战，仍要求新 v2 用户提前完成 TLS 握手。

## 测量证据

`summary.json` 的 schema 为 `sms-three-stage-benchmark/v2`，`stages.csv` 列出四项
时间。`environment.json` 和 `deployment/setup.json` 保存独立部署信息。
`deployment/metrics/node-*/*.json` 保存逐 RPC 数值计量。实验自动检查两轮都满足：
离线有一次真实握手和 MASCOT、在线投递消费预建连接且没有握手/MASCOT、全体返回
正确的最终状态、全体记录重放拒绝。工作目录含私有凭据和模拟收件内容，只公开测量报告。

以下记录各次独立测量；v1 中的“注册”仅是份额登记，不能与 v2 完整注册比较。

## 2026-11-19 三方流程复测

本次未修改协议代码，重新运行完整注册确认和独立认证。环境为 i7-12700、8 个可见
逻辑 CPU，同机三个节点进程、模拟短信网关、自动收件人；单次样本，不是多轮平均值。
报告：`/tmp/sms-three-party-flow-retest-20261119/summary.json`。

| 阶段 | 秒 |
| --- | ---: |
| 注册前离线握手 | 87.400717 |
| 完整注册确认在线过程 | 88.356986 |
| 认证前离线准备 | 114.665079 |
| 完整在线认证 | 60.456009 |

认证离线包括挑战 HMAC 准备 26.472482 秒和 TLS 握手 88.192586 秒。
认证在线包括挑战请求与生成 0.307339 秒、投递完整路径 60.026611 秒、模拟接收
0.050028 秒、响应及最终验证 0.072018 秒。注册在线包含手机号份额提交和短信发送
88.224980 秒、模拟接收 0.057551 秒、响应验证及确认 0.074442 秒。

从零开始且把各自离线工作计入，注册为 175.757703 秒，单次认证为 175.121088 秒；
不含部署、刻意插入的空闲和重放负例。注册在线现场执行挑战 HMAC 预处理，后续认证
把它前移，所以不能仅凭两段在线时间判断协议总工作量差异。

核验三节点的最终 profile 均为 registered；两轮均只在线消费一次预建 TLS，在线投递
握手次数和 MASCOT 次数均为 0；全体返回对应成功结果并拒绝重放；验证后删除私有
挑战文件。应用数据格式化、AES-GCM、回执和关闭记录仍有在线预处理。

## 2026-11-19 v2 三方单次实测

原始报告 `/tmp/sms-offline-tls-registration-20261119/summary.json`。

| 阶段 | 秒 |
| --- | ---: |
| 注册前离线 TLS 握手 | 85.134034 |
| 注册在线全过程（含短信确认，握手已提前） | 86.235792 |
| 认证前离线准备 | 151.156930 |
| 完整在线认证 | 61.930229 |

认证离线细分为挑战 HMAC 25.653461 秒、预建 TLS 125.503456 秒。
认证在线细分为挑战生成 0.275960 秒、投递 61.456441 秒、模拟接收 0.090159 秒、
用户响应和最终验证 0.107651 秒。注册在线包含 HMAC 现场预处理，所以不能直接与
认证在线作同工作量比较；以前的 0.009 秒份额登记也不是完整注册。

三方均完成注册后再通过一个新轮次认证。两轮的逐节点记录均确认离线一次握手、
在线一次消费保留连接、在线握手次数和 MASCOT 次数为 0。两轮重放均被全体拒绝。
每节点存在注册确认记录，两条 TLS 会话均在 Finished 验证后成功关闭，轮次私有挑战
文件在验证后删除。这里的“在线无握手”不代表应用加解密没有现场预处理。

这些是同机独立进程、模拟网关的单次实测；本次两个握手的耗时也有明显差异，尚未
隔离系统负载及保留预处理工作进程的资源影响。不能将前后不同轮次的差值解释为严格
的算法加速比，也不声称总计算成本降低或已达到论文性能。

## 2026-11-18 三方单次实测

环境为 Linux x86_64、Intel i7-12700、8 个可见逻辑 CPU、Python 3.12.3，
同机 loopback、三个独立节点进程，使用现有 TLS 1.2 后端。

| 阶段 | 秒 |
| --- | ---: |
| 注册 | 0.008963 |
| 认证前离线准备（挑战 HMAC） | 21.095999 |
| 完整在线认证 | 136.372189 |

在线细分：请求及联合挑战生成 0.244358 秒；TLS 投递完整路径 135.992138 秒；
模拟用户收取 0.046177 秒；用户响应计算、发送、联合验证及最终结果返回 0.089502 秒。
TLS 投递路径占在线时间约 99.72%，包含未前移的 TLS/MASCOT 准备工作，
不是单纯网络传输时间。离线完成后的空闲 1.000409 秒不计入任何阶段。

三方均注册、准备、投递和认证成功，随后三方均拒绝重放。每个节点的三份提前准备
材料均完成一次消费；15 个投递原生任务均有完整 EMP 计量记录。
这是一次功能性计时，不是多轮均值，也不能直接与不同硬件、RTT、TLS 版本的论文结果
作等价性能结论。

原始结果：`/tmp/sms-three-stages-measured-20261118/summary.json`，同目录有 CSV、
环境及逐节点记录。环境文件从旧 benchmark 继承的预处理说明已在测量后修正为
实际执行范围，保留了当次运行的源码哈希和所有原始计时值。
