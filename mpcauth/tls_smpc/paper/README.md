# TLS-in-SMPC 论文对比实验

本目录提供独立的 TLS 1.3 实验实现，使用真实 EMP、MASCOT 和标准 OpenSSL 服务端。
原有 `CollectiveTLSBackend` 的 TLS 1.2 路径及 SMS 业务接口继续保留。
有限进程 SMS 实验通过 `sms_auth.prototype_benchmark --tls-backend paper13` 可调用本模块；
常驻服务接口仍保留旧后端。
这不是 Email 认证业务的完成版本，也没有把普通 TLS 客户端冒充联合 TLS 客户端。

已通过的完整交易、五方内存调整后的补测、耗时拆分及测试日志见
[2026-11-26 验证报告](../measurements/20261126-paper-tls13/RESULTS.md)。

## 运行

在项目根目录构建 2–5 方原生程序，以及专用于此实验的 MASCOT 运行时：

```bash
cmake -S . -B build -DTLS_SMPC_PARTIES='2;3;4;5'
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 tls_smpc_native_5 tls_smpc_crypto_circuit_test -j2
bash scripts/setup_paper_tls.sh
python3 -m tls_smpc.paper.benchmark --parties 2 3 4 5 --warmups 0 --repeats 1 \
  --output tls_smpc/measurements/paper-tls13-new.json
```

默认不预热、每个参与方数量只跑一次，以确认正常通过；重复性能实验可显式指定
`--warmups 0 --repeats 3`。单次结果不提供标准差，也不当作稳定性能结论。
默认性能模式关闭纯诊断子阶段屏障及逐任务 fsync，保留协议同步、独占文件创建和一次性消费；
不支持崩溃后恢复预处理状态。`--diagnostic` 恢复诊断屏障和 fsync。
`--mascot-batch` 控制真实 MASCOT 批量，默认 1024；不同批量的样本应分开统计。
`--workload heartbeat` 用一条加密 SMTP `NOOP` 和一条加密回复替换邮件交易，仍单列冷连接握手。
`--mascot-syscalls` 使用本机 `strace` 输出 MASCOT 离线子进程的 syscall 次数和墙钟汇总。
它是独立诊断模式。多个线程的 syscall 耗时可能重叠，普通 `read` 和 `write` 可能同时涵盖网络与磁盘。
`popen.seconds` 记录父进程启动子进程的调用时间。MASCOT 连接后的 TLS 握手、基础 OT 和
材料生成仍需要后端内部计时才可以独立划分。
输出文件必须不存在。依赖 Python `cryptography`、MP-SPDZ 编译依赖 `gmpy2`；
可使用既有的 `tls_smpc/runtime/python` 目录。构建脚本开头列出 C++ 系统依赖，
不会自动修改系统软件包。`--home` 可指定已构建的独立运行时。
脚本使用 MP-SPDZ 0.4.3 和固定版本 SoftSpoken，不开启 `INSECURE`，
不使用 `Fake-Offline`，不改动生物认证的 MP-SPDZ 运行时。
二进制含本机 CPU 优化和动态库路径，迁移到其他机器后应重新构建。

每个参与方由独立 Python 进程运行，只读取自己的私钥和输入份额。
实验控制器为已知测试邮件生成随机 XOR 份额，仅汇总已知 SMTP 回复以验证结果。
一次试验使用临时证书、全新 MPC 材料和连接，结束后删除临时材料。
本机固定使用控制端口 22000 起、EMP 端口 25000 起，不应同时启动多个本基准。

持久化 EMP 在完成预处理检查后释放临时三元组/认证缓冲区，并将线材数组仅有在线用途的
输入、输出边界复制到新分配区，保留原索引。新分配区中间部分不写入，利用按需分页减少
驻留内存；完整混淆表和求值标签仍保留。这个调整不复用一次性材料，也不删减 MAC 检查。
具体内存收益依赖分配器和操作系统，不能视为各平台相同的空间保证。

## 实际协议

固定配置为 TLS 1.3、P-256、`TLS_AES_128_GCM_SHA256`、RSA-PSS/SHA-256。
各方生成独立随机标量 \(a_i\)，本地计算 \(A_i=a_iG\)，先对公钥和随机盐承诺，
全体确认承诺集合后揭示并校验，公开相加得到
\(A=\sum_i A_i\)。收到服务器公钥 \(B\) 后，各方本地计算 \(Z_i=a_iB\)。
MASCOT 内计算 \(Z=\sum_i Z_i\)，将仿射横坐标转换为 XOR 份额。
因此 MPC 不再计算完整的椭圆曲线标量乘法。

点加使用完整投影坐标公式；输入点执行曲线检查。非零随机域元素盲化投影分母，
公开的盲化值只暴露其是否为零。横坐标使用严格全域位分解，针对 P-256 预留两个
独立拒绝采样候选：单次拒绝概率小于 \(2^{-32}\)，两次均拒绝概率小于
\(2^{-64}\)，此时中止。接受条件下掩码在域上严格均匀，不使用模约减产生的偏差。
这避免了通用 `BitDecFull` 最多 40 次尝试带来的大量多余离线材料。

各方确认 `ServerHello` 后执行 MASCOT 在线点加及 EMP 内的 RFC 8446 握手 HKDF，
输入绑定同一会话和双方 Hello。转发的加密握手记录按序收集，全体一次确认完整批次，
然后公开仅用于握手的密钥材料。每方校验证书链、名称、有效期、CertificateVerify
和服务器 Finished；客户端 Finished 由 MPC HMAC 生成。应用流量密钥不公开。

每个方向的应用 AES 密钥只扩展一次；同时计算并保留本节点
\(H,H^2,\ldots,H^5\) 份额，\(H=\operatorname{AES}_K(0^{128})\)。
记录加密在 EMP 内完成 CTR 和 \(\operatorname{AES}_K(J_0)\)；公开密文后，
每方对公开 AAD/密文与自己的 H 幂份额线性计算 GHASH，联合公开最终标签。
解密时在 MPC 内验证 GCM 标签，失败则抑制明文输出；只返回本节点明文份额。

## 计时边界

所有阶段独立计墙钟时间，阶段间屏障不计入；集体阶段取各方墙钟的最大值。
编译、测试证书及测试输入生成在试验外完成，不通过减去子计时来估算在线阶段。

| 字段 | 实际包含的工作 |
| --- | --- |
| `system_init` | 控制 mTLS、配置一致性、持久化 EMP 通道及基础 OT 初始化；MASCOT 工作目录、程序和证书准备 |
| `handshake_offline` | 本地临时密钥、公钥汇总、随机数承诺/揭示；真实 MASCOT 材料；握手 KDF、应用 KDF、Finished、双向 AES 缓存电路预处理 |
| `tcp_starttls` | 与外部服务建立 TCP，读取 SMTP greeting，明文 EHLO/STARTTLS |
| `handshake_online` | 从发送 ClientHello 到各方应用记录层就绪；含本地 ECDH、MASCOT 在线点加/转换、两阶段 KDF、证书/签名/Finished 校验、客户端 Finished，以及应用 AES/H 幂缓存的在线生成 |
| `data_offline` | TCP 连接之前准备全部记录电路，不含消息值、nonce 或标签 |
| `data_online` | 发送完整 SMTP 交易、读取并联合验证回复；禁止现场补充预处理 |

MASCOT 离线程序本身仍包含它的进程启动、连接和基础 OT 成本，归入握手离线，
没有将这些尚未抽离的成本假称为系统初始化。数据离线现在在握手离线后、TCP 连接前执行，
电路不依赖具体应用密钥；同时保留两批材料需要 16 个原生槽位。
连接打开后也可准备新一批记录，支持长连接 SMS 实验，每轮重新生成一次性材料。
握手在线还包含可在分布式系统中占用时间的协调消息和检查。

`raw_consume_metrics` 保留原生诊断：某些离线指标到 consume 时才发出。
程序将它们归回相应离线阶段；其中子项相互包含，不能把全部 `.seconds` 相加。
持久化 worker 的 `transport` 诊断可能包含等任务的时间，不能再作为初始化时间相加。
论文对比应使用 `wall_seconds` / `summary` 的完整阶段值。
另有连续计时 `elapsed_seconds.offline`、`request_to_reply`、`init_to_reply`，由连续墙钟得到。
基准额外设置的阶段屏障只在 `--diagnostic` 下启用，并计入跨越它们的连续区间。
`request_to_reply` 从 TCP 建连前开始，到应用交易完成，
不包含真实短信投递或人的输入。性能模式的原生子计时没有额外同步，只供诊断。

各节点阶段指标中的 `control.*_frames` 和 `control.*_bytes` 统计控制通道的 JSON 帧，
包含长度前缀。EMP 通信使用 `prepared.emp.*.sent_bytes` 指标。`application_records`
按方向给出应用字节数、TLS 记录字节数、记录数、总门数和 AND 门数。TLS 记录字节数
涵盖记录头、内容类型和 GCM 标签。门数覆盖应用记录电路，握手时生成的 AES/GHASH 缓存另计。
每个节点的 `circuits` 按任务列出握手 HKDF、应用 HKDF、客户端 Finished、双向缓存和应用记录的
门数、规划及离线/在线墙钟。`native_metrics` 给出认证三元组生成、函数相关准备和在线运行的时间
及发送字节数。`emp.garbled_tables.sent_bytes` 只统计混淆表，适用于图 5(c) 的字节口径。
该值包含在函数相关预处理通信内，三元组生成流量也已经包含在函数无关预处理通信内。
需要带这两项字节计数的报告时，先重建对应方数的原生程序。

编译报告保留公开材料需求，试验结果保留预处理文件大小，不保留材料内容。
MASCOT 份额输出改为两个 128 位分块，避免 256 位整块在有限域中发生模约减。
SHA-256 的单 AND 进位/多数函数优化也用于 Finished 和 SMS HMAC；MAC 校验仍启用。
跨 MASCOT/EMP、跨电路秘密状态的完整恶意安全绑定仍未补齐，公钥承诺修复不代表
已经完成这些协议组合证明，不宣称安全性与论文完全等同。

## 固定 SMTP 负载与限制

邮件正文 34 字节，TLS 内发送 165 字节，包括 EHLO、MAIL FROM、RCPT TO、DATA
以及测试邮件。回复共 40 字节。`L=5` 包含 GCM 的 AAD、密文和长度块：每条记录
最多 47 字节应用数据，加 1 字节 TLSInnerPlaintext 类型后为 3 个密文块。
整个交易为 6 个发送记录、5 个接收记录，具体内容见 `workload.py`。
不包含 DKIM、短信网关转发、收件箱轮询、用户验证码回传，也不包含 teardown。
这不是认证端到端耗时；165 字节总量相同也不意味着与作者的 SMTP 报文逐字节相同。

本机标准 OpenSSL 实验使用四条加密服务端握手记录。独立节点入口可用
`--encrypted-server-records` 指定已知对端的记录条数。全体节点须使用相同的值，
并且该值须对应完整握手批次。加密记录边界由实验配置提供。
不支持 HRR、会话恢复、客户端证书、KeyUpdate、ticket、应用记录 padding，
不同记录布局直接报错。保留证书、签名、Finished、GCM 和多方一致性校验。
这是固定配置的功能实验，不声称是经过安全审计的通用 TLS 实现。

## 与论文比较

参考 [MPCAuth 原文](https://eprint.iacr.org/2021/342.pdf) §III-D、§V-A、Table I，
以及 [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)。
论文方案说明使用 AES-128，但实验文字出现 AES-256；此处明确选择 AES-128，
不把这个差异隐去。论文 SMS 表格中括号内的时间是预先建立 TLS 连接的情形，
不能解释为“不含 DKIM”。

[作者的公开 Bristol 电路](https://github.com/n-for-1-auth/circuits/tree/cab09737ee7a76ead1cefa43860c949e8d7b16df/key-derivation)
提供分步 HKDF 文件及门数。该目录说明其应用无需解密服务端回复，因此只包含客户端方向的
应用流量秘密派生。本实验同时派生双向应用流量秘密，并联合解密和校验 SMTP 回复。
对照门数及延迟时应注明方向和输出范围。

论文每个参与方使用独立服务器，节点间约 20 ms RTT、2 Gbps。本机运行器是多进程
共享一台机器、loopback、没有网络整形；因此只能验证功能、定位成本、比较本机版本。
`PaperSession` 使用公共 N 方拓扑，`node.py` 可按各自配置在独立主机启动；迁移实验时
需要另外配置远端 SMTP、各节点地址/证书/端口、同步开始和结果收集，并单独验证网络条件。
不要在宿主机全局 loopback 上套用 `tc` 后把结果当作独立服务器测试。
若要正式对照论文，使用独立主机/网络命名空间，测出真实 RTT/吞吐，并报告机器资源、
重复次数和标准差；本机结果不会通过缩小计时范围强行对齐论文数字。
