# TLS 1.2 EMS 密钥派生（实验阶段 1）

本阶段在现有 `ecdhe_ready` 句柄上继续，完成 ClientKeyExchange 发送和两轮真实
N 方 MPC PRF，最终状态为 `keys_ready`。**尚未发送 ChangeCipherSpec/Finished，
没有建立完整 TLS，也没有发送短信。** 完整会话使用后续 [SESSION.md](SESSION.md)
中的显式 `CollectiveTLSBackend`。

这是 TLS 1.2 固定套件实验实现，不是论文 TLS 1.3 实现的等价复现。

## 模块与流程

- `key_schedule.py`：不可变请求、来源绑定、EMS transcript 和本节点密钥份额。
- `key_schedule_backend.py`：复用 `NativeCryptoBackend`，串接主密钥与通信密钥派生。
- `coordination/coordinator.py`：在同一控制通道及网关 TCP 上继续；全体确认输入、
  中继发送 ClientKeyExchange、运行 MPC、确认完成、失败关闭连接。

固定算法（所有 `PRF` 都是既有 MPC P_SHA256）：

```text
transcript = ClientHello || ... || ServerHelloDone || ClientKeyExchange
session_hash = SHA256(transcript)
master_secret = PRF(premaster, "extended master secret", session_hash)[0:48]
key_block = PRF(master_secret, "key expansion", server_random || client_random)[0:40]

client_write_key = key_block[0:16]
server_write_key = key_block[16:32]
client_write_IV  = key_block[32:36]
server_write_IV  = key_block[36:40]
```

transcript 包含握手消息头，不包含 TLS 记录头。既有 `PreparedHandshake.transcript`
最初截止 ServerHelloDone；派生成功后扩展至 ClientKeyExchange，不能再次追加。
固定套件为 AES-128-GCM，key_block 没有独立 MAC key 字段。

依据：[RFC 7627 §3–4](https://www.rfc-editor.org/rfc/rfc7627.html#section-4)、
[RFC 5246 §6.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.3)、
[RFC 5288 §3](https://www.rfc-editor.org/rfc/rfc5288.html#section-3)。

## 运行

需要对应 N 的 `build/bin/tls_smpc_native_<N>`，以及既有 MASCOT 运行时。
当前真实集成测试覆盖 2、3、4 方；其他 N 还需构建对应原生程序，不能只改 JSON。

```bash
bash scripts/local_tls_smpc_coordination_demo.sh --parties 3 --derive-keys
```

默认控制/MASCOT 端口从 42000 分配，EMP 使用独立 `--emp-base-port 35000`；
端口映射会检查与集群控制/MASCOT 地址的冲突。支持 `--timeout 180`，超时覆盖
准备后启动的联合握手及密钥派生，进入新阶段不会重置截止时间。
演示只收集公开摘要，完成后关闭句柄。`gateway_connection_retained` 仅描述关闭前
的检查结果，不能用输出 JSON 恢复 TCP 连接。

独立节点部署可先生成配置：

```bash
python3 -m tls_smpc.coordination.demo --parties 3 --derive-keys --prepare-only \
  --output-dir /tmp/ems-experiment
```

沿用 `coordination/README.md` 的网关与节点启动命令，在每个节点命令增加
`--emp-transport /tmp/ems-experiment/nodes/node-N/emp-transport.json`。
可用 `--crypto-binary` 指定对应 N 的原生程序。
节点 CLI 的 `--output` 是权限 0600 的**本节点私有文件**，包含 premaster 份额和
新生成的 `key_shares`；不要汇总这些文件。stdout 和协调状态文件只含公开摘要。

Python 同进程继续：

```python
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.key_schedule_backend import KeyScheduleBackend
from tls_smpc.native_backend import default_binary

with coordinator.prepare(session, local, mascot_transport, credential_dir) as prepared:
    backend = KeyScheduleBackend(NativeCryptoBackend(default_binary(session.cluster.party_count)))
    keys = coordinator.derive_keys(prepared, backend, emp_transport)
    # keys.master_secret / client_write_key / server_write_key / client_write_iv /
    # server_write_iv 都是本节点 LocalShare，不是完整秘密。
    # 后续记录层和 Finished 必须继续使用这个句柄；此处仍不能发送应用数据。
```

`derive_keys` 只接受当前协调器的未消费句柄。原生 PRF 序号 0、1 为本阶段保留；
调用方不得在同一会话先执行其他占用这些序号的 crypto 操作。
输入/端口/电路计划不一致会在发送 ClientKeyExchange 前中止。发送后失败不重试，
必须使用新会话。取消会终止本节点正在运行的 MPC，关闭连接并释放节点锁。
私有输出留在本地内存；Python 不提供秘密字节内存清零保证。

## 验证与边界

```bash
python3 -m unittest tls_smpc.tests.test_key_schedule -v
TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest tls_smpc.tests.test_key_schedule -v
```

离线测试覆盖 EMS 消息边界、随机数顺序、GCM 布局、错误绑定与结果可见性。
另用测试专用明文电路求值器运行实际 PRF 电路，以公开测试客户端标量建立
OpenSSL MemoryBIO 会话，构造并验证双方 Finished，检验派生结果的互操作性。
该测试中的普通 AES/明文操作只用于验证，不是生产路径的 Finished 实现。
网络测试使用真实 EMP/MASCOT：2/3/4 方合成公开向量与独立 HMAC 参考计算比较；
真实测试网关的 ECDHE 到密钥派生衔接；端口映射分歧；取消和重复调用。
独立节点 CLI 和一键演示也覆盖新增阶段。仅合成向量测试会重建结果，实际协调器
和演示不汇集密钥份额。

当前只是功能实验：跨 MASCOT/EMP 运算重新输入 XOR 份额时，尚无完整的恶意输入
一致性证明。公开摘要一致不证明秘密输入正确；后续 Finished 也不能代替全协议
安全证明。文档和实验报告不得将阶段测试通过描述为完整恶意安全认证。

后续记录层与 Finished 已实现，见 [SESSION.md](SESSION.md)。新 MFL512 profile
公开固定 IV，秘密 Finished 在 MPC 中哈希/比较；AES/GCM 上限已扩展为 512 字节。
