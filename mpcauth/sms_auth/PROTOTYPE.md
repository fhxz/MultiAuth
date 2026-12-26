# SMS 有限进程实验原型

运行入口（输出目录必须不存在）：

```bash
python3 -m sms_auth.prototype_benchmark --parties 3 --tls-mode established \
  --warmup 1 --rounds 3 --output-dir /tmp/sms-prototype-established
python3 -m sms_auth.analyze_prototype --directory /tmp/sms-prototype-established
```

支持已编译的 2/3/4 方后端。分析 2 方时指定 `--reference-node node-2`。
旧 `sms_auth.three_stage_benchmark` 和节点 RPC 入口仍保留；它们不是这个优化原型。

默认 `--runtime-mode persistent` 在每轮预处理前增加一次系统初始化，复用原生进程、
通信通道、线程池和基础 OT 上下文；`--runtime-mode fresh` 保留逐任务初始化的对照。
详细材料清单、复用边界和计时公式见 [PRECOMPUTATION.md](PRECOMPUTATION.md)，
同版本实测见 [EXPERIMENT_RUNTIME_20261120.md](EXPERIMENT_RUNTIME_20261120.md)。

## 执行方式和计时

一个客户端驱动 N 个独立 worker 和一个独立模拟短信网关。worker 仅加载自己的配置和
份额。客户端与 worker 通过本机私有管道交互；节点之间仍使用原有认证控制信道、EMP
和 MASCOT。此模式没有节点 HTTP 服务、反复 inspect 或业务轮次落盘。注册资料只在
worker 内存中保存，进程结束后丢弃。原生任务仍保留一次性消费标记和数值审计文件。

客户端不读取服务器的挑战、响应或 TLS 密钥份额；只有独立收件人进程读取模拟网关
收件箱，模拟用户获得 C。每台服务器收到的是不同的 Ri，不能接收完整 C。

| 指标 | 范围 |
| --- | --- |
| system init | N 方计算通道、线程池和基础 OT 初始化；不生成本轮三元组等消耗材料 |
| TLS setup | 真实 TLS-in-SMPC 握手全部完成；单独计量，保留连接 |
| 每轮 offline | HMAC 批量电路、秘密 HTTP 格式化、回执谓词、双向 TLS 应用记录的真实 EMP 预处理 |
| 注册 online | 用户生成并提交手机号份额 → 新鲜挑战生成、SMS 投递 → 模拟接收 → 分别返回 Ri → 全体确认注册并返回结果 |
| 认证 online | 用户请求 → 新鲜挑战生成、SMS 投递 → 模拟接收 → 分别返回 Ri → 全体验证并返回结果 |
| teardown | 所有轮次完成后的 TLS 关闭；不计入每次用户认证 |

注册和认证调用同一个 worker 的 `begin` / `verify` 流程，使用相同预处理策略。
注册只在短信验证成功后加入内存中的已注册用户集合；错误响应和重放均不能确认注册。
默认一次注册、一次认证预热、三次正式认证；注册是单次样本，不能称为注册平均值。
在线时间包括自动收件人进程、客户端 HMAC 计算、全部服务器结果返回，不包括人工输入。

`established` 模式先完成握手，注册与后续认证真正复用同一条 TLS 连接。每轮使用新鲜
EMP 材料和递增 TLS 序号，绝不复用预处理随机数或 GCM nonce。网关使用固定
Content-Length 回执划分消息边界，MPC 验证完整回执中的成功状态与 request_id。
认证不依赖 TCP EOF；回执不是完整、正确的本轮成功响应就不能进入成功验证。

`--tls-mode cold` 用于诊断：认证请求之后才握手。此时仅 HMAC、格式化、回执电路
提前准备；握手和应用 AES/GCM 的预处理仍计入在线时间。**它还不是论文中已提前完成
握手 MPC 预处理的冷连接实现**，不能把两者的在线时间当作同条件比较。

## 已实现的计算优化

- AES 使用 BearSSL/Boyar–Peralta 32-AND S-box；保留上游许可证及出处。
- 秘密长度/字符范围使用按位比较，保留手机号、API key 和零填充合法性检查。
- 三个 HMAC 共用一次密钥 ipad/opad 前缀计算，在同一电路内分别定向输出。
  `Ri = HMAC-SHA256(C, domain || session_id || uint32_be(i))` 保持不变。
- 回执比较直接公开布尔结果，省去再启动一个 MPC 任务打开谓词。
- `PreparedAead` 固定电路形状，允许真实 nonce/AAD/密文/tag 在线到达；各方公开输入
  的一致性由电路检查，错误标签在电路内将明文门控为零。
- 精简成功回执；保持 256 位挑战和原有秘密字段长度上界，没有缩短密钥/挑战来凑时间。

`tls_smpc.preprocessing.PreparedCrypto` / `tls_smpc.prepared_aead.PreparedAead` 先完成真实 EMP 的
每轮状态构造、function-independent、function-dependent，再返回 READY。persistent 模式的基础 OT 已在系统初始化完成。在线输入尚未提供；
消费时才传入。进程必须存活；超时、错误绑定、取消、失败消费均不能重用材料。
`CollectiveTLSSession.prepare_application_records(layout)` 提供公共记录长度计划，
意外分片、长度或额外记录会中止，不会静默在线补做预处理。

## 尚存的论文差异

当前外部 TLS 后端仍是 TLS 1.2；尚未实现 TLS 1.3 的握手优化、本地椭圆曲线标量乘法
配合 MPC 点加法、跨记录复用 AES 扩展密钥及 GCM H 幂表。当前 MASCOT 在 MPC 内做
两次完整 P-256 标量乘法；记录层每轮仍准备完整 GCM 电路。

实验请求为 499 字节、成功回执为 108 字节（默认网关域名）；34 字符/298 字节的论文
负载与本原型的 64 字符挑战、固定填充 API key/手机号、request_id 不同。
实际长度以 `request_template` / `compact_receipt` 为准。

论文表 II 的 SMS 是离线 **12.26 (4.10)** 秒、在线 **1.48 (0.56)** 秒；括号是已建 TLS
连接的成本，不是 DKIM 开关。硬件、网络、阶段边界和协议尚未全部对齐，不能以在线
低于 1.48 秒就宣布复现了论文性能。来源：[MPCAuth 论文](https://eprint.iacr.org/2021/342.pdf)。

`summary.json` 是客户端墙钟时间；`node-events.json` 是逐阶段数值测量；`analysis.json`
给出指定参考节点的电路门数和 EMP 阶段耗时。不要把三个并行节点的耗时相加。
环境和源码/二进制哈希分别在 `environment.json` / `deployment/setup.json` 中。
原始目录含私有凭据和模拟收件内容；分享报告时只使用不含秘密的测量文件。
