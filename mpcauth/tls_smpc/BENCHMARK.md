# TLS-in-SMPC 的流程与实验口径

这里测试的是仓库当前实现，不是论文 Figure 5 的同条件复现。入口为
`python3 -m tls_smpc.benchmark`。N 表示共同组成一个 TLS 客户端的 MPC 参与方数量；
普通 TLS 对端不计入 N。测试使用合成消息，不发送真实邮件或短信。

## 各方操作

| 阶段 | 中继参与方 P1 | 其余参与方 Pi | 普通 TLS 对端 S |
|---|---|---|---|
| 系统初始化 | 与各 Pi 建立 MPC 运行通道，初始化线程、基础 OT | 同样初始化自己的通道、线程和基础 OT | 加载证书，监听 TCP |
| 握手协商 | 参与配置一致性、随机贡献承诺/揭示；发送 ClientHello；转发服务端握手消息 | 参与一致性和随机生成；独立校验证书链、域名、签名、协商参数及消息摘要 | 返回 ServerHello、证书及 ECDHE 参数 |
| ECDHE | 与所有 Pi 一起运行 MASCOT；得到公开客户端公钥和本地 premaster 份额 | 同样运行 MASCOT，只取得自己的份额 | 根据客户端公钥计算共享秘密 |
| 密钥派生 | 参与两次 EMP PRF；只持有本地主密钥、通信密钥份额 | 相同 | 普通 TLS 密钥派生 |
| Finished | 参与 PRF、GCM、秘密 transcript 哈希、Finished 比较；负责收发 TLS 字节 | 共同计算并核验 Finished；同意进入 OPEN | 验证客户端 Finished、返回服务端 Finished |
| Data Exchange 离线 | 为已知长度的发送/接收记录生成新鲜 EMP 相关随机量及电路材料 | 相同；不提交真实 AES 密钥或消息份额 | 等待请求 |
| Data Exchange 在线发送 | 提交本地密钥和消息份额；取得密文/tag 后转发 | 提交各自份额，并核对公开 nonce/AAD 和记录操作 | 普通 TLS 解密、验证 tag、读取消息 |
| Data Exchange 在线接收 | 广播对端密文；参与验证 tag；取得自己的回复明文份额 | 核对密文并参与认证解密；只取得自己的回复份额 | 加密回复 |
| 关闭 | 联合生成 close_notify 并发送 | 参与生成、释放会话 | 收到关闭通知 |

P1 同时也是 MPC 计算参与方，不是可信解密代理。此实现要求全部 N 方参与。
参与方的控制连接本身采用 mTLS；它与 N 方联合构造的外部 TLS 连接是不同的连接。

## 当前代码中的计算

代码位置：`coordination/coordinator.py`、`native/crypto/key_exchange/p256.mpc`、
`key_schedule.py`、`session_backend.py`、`native/crypto/gcm.cpp`。

设 P-256 基点为 G、服务端临时公钥为 B=bG。当前代码在 MASCOT 中生成秘密
256 位标量 d，检查范围后，在 MPC 内计算 Q=dG、Z=dB；公开 Q，将 x(Z) 转为
各方 XOR 份额。它不是各参与方在本地计算标量乘法的实现。

TLS 1.2 EMS 密钥派生为：

```text
premaster = x(Z)                                      # 32 bytes
master = PRF_SHA256(premaster, "extended master secret",
                   SHA256(transcript_through_ClientKeyExchange), 48)
key_block = PRF_SHA256(master, "key expansion",
                      server_random || client_random, 40)
key_block = K_client[16] || K_server[16] || IV_client[4] || IV_server[4]
verify_data = PRF_SHA256(master, finished_label, SHA256(transcript), 12)
```

这些秘密值留在份额中；固定 IV 在 Finished 前作为公开元数据打开。AES-GCM 每条记录：

```text
nonce = fixed_IV[4] || explicit_nonce[8]
AAD   = sequence[8] || content_type[1] || version[2] || plaintext_length[2]
H     = AES_K(0^128)
J0    = nonce || 0^31 || 1
C_j   = M_j XOR AES_K(inc32^j(J0)), j starts at 1
Y_0   = 0; Y_j = (Y_(j-1) XOR X_j) * H in GF(2^128)
tag   = AES_K(J0) XOR Y_last
```

X 包含补齐后的 AAD、密文及长度块。解密电路验证完整 tag 后才输出可用明文份额。
当前每条记录的电路都会包含 AES 密钥扩展、H 的计算和完整 GHASH；跨记录尚未复用
论文所述的秘密扩展密钥及 H 幂次份额。不能把删除 tag 验证当成性能优化。

## 与论文的对应关系

参考 [MPCAuth 原文](https://eprint.iacr.org/2021/342.pdf) Figure 5、Table I 和 III-C/D：
论文采用 TLS 1.3；本地计算 αiG、αiB，MPC 计算 Z=ΣαiB 后派生密钥；并复用 AES
扩展密钥、H 幂次份额。论文 III-D/Figure 6 写 AES-GCM-128，V-A 写 AES-GCM-256，
存在表述不一致，不能仅据此认定实验套件已完全匹配。本文实现明确是 TLS 1.2/AES-128。

论文 Table I（秒）：

| N | Handshake 离线 | Handshake 在线 | Data Exchange 离线 | Data Exchange 在线 |
|---|---:|---:|---:|---:|
| 2 | 7.43 | 0.67 | 2.52 | 0.38 |
| 3 | 8.16 | 0.92 | 2.90 | 0.39 |
| 4 | 11.11 | 1.08 | 3.37 | 0.41 |
| 5 | 14.83 | 1.38 | 3.69 | 0.43 |

论文负载为 34 字节邮件正文、165 字节总发送内容。论文在各方独立的 EC2
c5n.2xlarge 上运行，服务器之间 20 ms RTT、2 Gbit/s。本次全部参与方共享一台虚拟机，
使用 loopback，不注入延迟或限速。Table II 的括号表示已有 TLS 连接，**不是不含 DKIM**。

本次取相同的 N 和发送字节数，165 字节仅用一条 TLS 记录发送，再认证解密一条
8 字节合成 ACK；没有 SMTP 状态机、STARTTLS、DKIM 或邮件投递。
论文 L=5 的分块与当前 MFL512 的记录布局不同。因此本测试适合定位现有实现成本，
不适合直接声称复现了论文 Data Exchange 延迟。

## 计时边界

- 构建、MP-SPDZ 编译缓存准备、测试证书生成、后端能力探测在计时前完成。
- `system_init`：两个常驻 EMP 槽位的通道、线程和基础 OT；单列，供后续两条记录使用。
- `handshake`：从调用 `open_session` 到所有 Finished 检查完成、连接 OPEN。
  包含握手内部实时执行的 MASCOT/EMP 预处理。当前握手并未使用上述常驻槽位，
  它的 8 个 EMP 作业各自的 setup 仍在此项中，不能说所有初始化均已移出。
- `data_prepare`：握手后、应用发送前，为一条发送和一条接收记录做真正预处理。
  未提供真实私有输入；每次都生成新材料，不重复消费。
- `data_exchange`：提交发送份额、联合加密、发送、收到回复、联合验证 tag 和解密，
  直到各方获得回复份额。包括控制通道协调、传输和 Python 调度。
- `teardown`：生成并发送 close_notify，单列。
- 每阶段同步开始，取最慢参与方耗时。各 N 串行、每 N 三次新会话；结果给均值与样本标准差。

握手没有可直接报告的“连接前离线 / 预处理后在线”两项墙钟测量。诊断中可分别累计
`EMP setup + independent + dependent + MASCOT preprocess` 和 `EMP online + MASCOT online`，
但后者不是可供真实用户观察的在线握手时间，更不是将前者从墙钟时间减去就实现了离线化。

此前 SMS 实验将完整握手放到“用户开始认证之前”，属于认证业务层的离线阶段；
它并不意味着 TLS 握手本身已实现论文那样的“ClientHello 之前完成 MPC 离线材料准备”。
这两个离线边界必须分开解释。

`prepared.emp.*` 指标在消费句柄时才完整回收，所以出现在 `data_exchange` 的 metrics 中；
其中 preprocess 值实际发生于 `data_prepare`，不可重复加到在线墙钟时间。
`transport.seconds` 包含整个 native 作业的存活/等待时间，与其他阶段重叠，不能再累加。

## 运行与验证

```bash
cmake -S . -B build '-DTLS_SMPC_PARTIES=2;3;4;5'
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 tls_smpc_native_5 -j 2
python3 -m tls_smpc.benchmark --parties 2 3 4 5 --repeats 3 \
  --output tls_smpc/measurements/my-run.json
```

运行前保证本机 42000 起的配置端口、35000 起的 EMP 及其派生槽位端口空闲。
输出文件不可已存在；完整试验成功后逐次原子保存 JSON。私有状态在临时目录清理，
报告只保存数值、公开环境和二进制哈希。基准验证对端收到全部 165 字节，与已知合成
输入完全一致；仅在测试编排器中重构非敏感的固定 ACK 来检查接收输出。
没有收集会话密钥或真实业务明文。

实际测量见 [2026-11-23 结果](measurements/20261123-tls/RESULTS.md)。
