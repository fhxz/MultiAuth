# N 方握手控制、中继与 ECDHE 调度

本模块把 `handshake/` 的本地验证接到真实网关 TCP 连接，并协调全部参与者运行
现有 MASCOT ECDHE。每个节点独立运行自己的 `Coordinator`，没有代替其他节点
作决定的中心验证器；`cluster.relay_id` 指定现有参与者之一承担外部报文转发。

**当前结束状态是 `ecdhe_ready`，不是 TLS 已建立。** 已取得共同客户端公钥和
各节点自己的 premaster XOR 份额，并保留中继持有的同一 TCP 连接。
可调用 `Coordinator.derive_keys()` 或演示参数 `--derive-keys`，继续完成
ClientKeyExchange、EMS/PRF 并返回 `keys_ready`，见 [密钥派生](../KEY_SCHEDULE.md)。
Finished 和加密应用记录仍需下一阶段接入。
`open_session()` 保持不可用，不发送短信、手机号或网关 API 凭据。

| 文件 | 职责 |
| --- | --- |
| `protocol.py` | 控制帧、严格字段、会话与序号绑定、阶段类型、截止时间 |
| `transport.py` | 全连接参与方 mTLS、直接收发、全体摘要核对及就绪屏障 |
| `relay.py` | 仅中继持有的原始网关 TCP、完整明文 TLS 记录读取和连接保留 |
| `coordinator.py` | 随机数协商、握手分发、独立验证、ECDHE 调度、持久化消费状态 |
| `__main__.py` | 独立节点命令行入口，私有结果文件权限 0600 |
| `demo.py` | 独立测试网关、节点测试证书和本机多方启动器 |

## 实际流程

1. 各节点预编译/检查 MASCOT 程序，校验本机凭据和网关 CA，锁定本节点并持久化
   本次会话已消费标记。参与人数来自 `ClusterConfig`，当前后端接受 2..16 方，
   实际端到端测试覆盖 2、3、4 方。
2. 每对节点建立一条 mTLS 连接，低索引节点连接高索引节点的 `control_port`。
   双向验证配置的参与方 CA，并要求证书是唯一 DNS SAN 对应的非 CA 节点证书。
   消息 sender 必须与连接中验证的证书身份一致，不能自行声明其他节点身份。
3. 各方直接相互确认会话、目标、策略、网关信任根、MASCOT 程序和证书映射摘要。
   每个节点贡献新生成的 32 字节公开随机数，先承诺、再公开，检查承诺并核对
   全部贡献向量，从中分别派生 ClientHello.random 与一次性 ECDHE context_id。
4. 全体确认确切 ClientHello 字节后，中继建立一个**原始 TCP** 网关连接并发送。
   网关 TLS 不交给中继的普通 `ssl` 客户端完成；普通 TLS 仅用于参与方控制通道。
5. 中继按记录读取网关字节，附连续记录编号转发给每个参与者。所有节点各自运行
   `HandshakeState`，检查证书、域名、有效期、ServerKeyExchange 签名和消息顺序。
6. 所有节点直接相互核对 `VerifiedServerFlight`、实际记录字节摘要及记录数，
   通过全体一致性检查后再核对 ECDHE 操作。中继发出的“成功”消息不能替代这些检查。
7. 每个节点调用自己的 `MASCOTKeyExchangeBackend.exchange()`；只得到自己的份额。
   控制通道仅核对客户端公钥和操作摘要，**不传输或收集 premaster 份额**。
8. 全体核对 ECDHE 输出后返回本机 `PreparedHandshake`。只有中继节点的句柄包含
   `GatewayRelay`，且在移交前检查连接未关闭、没有服务端提前发来的额外数据。

每个摘要阶段包含“相互核对”和“就绪”两轮。该机制要求全体参与，目标是相同输入
或中止，不提供掉线容错、门限降级、拜占庭共识的可用性或同时完成保证。
恶意节点可拒绝继续；部分节点可能短暂进入下一阶段，最终缺席、通信错误或超时
会中止本次尝试，不形成完整 TLS 会话。

## 一键演示

依赖与现有 handshake/ECDHE 模块相同：Python、cryptography、OpenSSL 3、
MP-SPDZ 0.4.3/MASCOT 和编译用 gmpy2。已有安装可直接运行：

```bash
bash scripts/local_tls_smpc_coordination_demo.sh --parties 3
# 可改为 --parties 2 或 --parties 4
```

可指定 `--spdz-home /path/to/mp-spdz-0.4.3`、`--base-port 42000`、`--timeout 180`。
也支持既有 `TLS_SMPC_SPDZ_HOME` 环境变量；默认只读复用仓库已有运行时。
`--output-dir /tmp/coordination-demo` 可以保留新建的测试部署目录，不能覆盖旧目录。

演示启动独立短信测试网关，再启动 N 个本地协调器及各自的原生 MPC 进程。
只汇总公开状态，检查同一客户端公钥和连接保留，然后关闭所有句柄与测试网关。
输出 `gateway_connection_retained: true` 表示**移交时检查通过**，不表示脚本退出后
仍有活连接。它不执行 Finished，也不提交 HTTP 短信请求。

测试网关新增 `--handshake-timeout`，默认仍为 5 秒；演示会显式增加等待时间以容纳
MPC。该参数只影响 TLS 握手，HTTP 请求读取仍为 5 秒。真实服务商可能有更短的
握手时限，需实测；不能通过发送应用数据或明文凭据来绕过 TLS 握手等待。

## 独立进程部署

生成测试节点和网关凭据，不启动任何服务：

```bash
python3 -m tls_smpc.coordination.demo --parties 3 --prepare-only \
  --output-dir /tmp/coordination-nodes --gateway-port 34443
```

先启动独立测试网关：

```bash
python3 -m test_services.sms_gateway serve --port 34443 \
  --cert-file /tmp/coordination-nodes/gateway/server.pem \
  --key-file /tmp/coordination-nodes/gateway/server.key \
  --api-key-file /tmp/coordination-nodes/gateway/api-key.txt \
  --state-dir /tmp/coordination-nodes/gateway-state --handshake-timeout 210
```

三个终端分别运行下面命令，把 `node-1` 改为对应节点。分布式部署只分发对应节点
目录，不能分发 issuer、网关私钥或其他节点目录；主机地址和端口要先统一配置。

```bash
python3 -m tls_smpc.coordination \
  --cluster /tmp/coordination-nodes/nodes/node-1/cluster.json \
  --session /tmp/coordination-nodes/nodes/node-1/session.json \
  --node /tmp/coordination-nodes/nodes/node-1/node.json \
  --transport /tmp/coordination-nodes/nodes/node-1/mascot-transport.json \
  --credentials /tmp/coordination-nodes/nodes/node-1/mascot-credentials \
  --spdz-home /path/to/mp-spdz-0.4.3 \
  --output /tmp/coordination-nodes/nodes/node-1/local-result.json \
  --hold-seconds 30
```

CLI 标准输出只包含公开状态；0600 的 `--output` 文件另含本节点 premaster 份额，
不得进入共享日志或发送给中继。`--hold-seconds` 是诊断保留时间，结束后连接关闭。
**不能通过这个文件在另一个进程恢复原 TCP 连接或旧 TLS 握手。**

## 同进程继续下一阶段

长期运行的节点服务应直接使用 Python 句柄，而不是运行完成即退出的命令行：

```python
from tls_smpc.coordination import Coordinator
from tls_smpc.key_exchange_backend import MASCOTKeyExchangeBackend

coordinator = Coordinator(MASCOTKeyExchangeBackend(spdz_home))
with coordinator.prepare(session, local, mascot_transport, credential_dir) as prepared:
    premaster = prepared.key_exchange.as_local_share()  # 仅本机的 XOR 份额
    client_key_exchange = prepared.client_key_exchange  # 公开握手消息，尚未发送
    transcript_so_far = prepared.transcript             # 截止 ServerHelloDone
    # 现可使用 coordinator.derive_keys(prepared, key_schedule_backend, emp_transport)
    # 确认并发送 ClientKeyExchange、计算 EMS/PRF；Finished 尚未实现。
    # 只有中继节点的 prepared.relay 非 None；其他节点不能建立替代网关连接。
```

`PreparedHandshake` 不是 `TLSSession`。`close()` 幂等，释放网关连接、控制连接和
节点锁；`Coordinator.cancel()` 可在等待控制消息或运行 MPC 时调用，会关闭连接
并终止本节点的原生 MPC 进程。协调器和消费过的会话不能再次使用。

## 状态、资源和限制

- `state/coordination.lock` 在准备和句柄持有期间排他占用；与原有原生运算锁分离，
  使协调器可调用原有 MASCOT 后端。其他原生任务仍受原有 `node_lock` 约束。
- `state/coordination/sessions/<session_id>/started.json` 在联网前持久化。
  失败也不可重用；新尝试需要新 SessionRequest nonce，成功后关闭也不删除记录。
  日志仅保存公开信息，私有份额只在本地返回值或显式 CLI 私有输出中。
- 网络和 MPC 共用本节点会话截止时间；超时 watchdog 会终止 MPC。
  编译、凭据和信任根的离线准备不计入该截止时间。控制帧不超过 64 KiB，
  TLS 明文记录及服务端消息总量继续受 handshake 模块限制。
- 控制连接绑定 `local.listen_host` 和每个节点的 `control_port`；MASCOT 使用
  `mpc_port`。本组合后端沿用 MASCOT 的限制，要求显式 `listen_host=0.0.0.0`。
  控制身份使用节点 DNS 证书，MASCOT 使用独立 P0..P(N-1) 证书，网关使用独立 CA。
- 只实现固定 TLS 1.2 `direct_tls`。`smtp_starttls` 明确拒绝，后续 Email 需要
  在同一外部连接上先执行受约束的 SMTP/STARTTLS 前导，再接入此流程。
- 删除或回滚状态目录不在防重放保护范围内。SIGKILL/断电后系统关闭 TCP，
  不能恢复旧握手；对进程组/服务的运维清理仍由部署方负责。
- 返回句柄不保证远端永不关闭，也不保证其他参与者未来继续在线。
  下一阶段仍需检查连接、阶段序号和全体参与，不能把 ecdhe_ready 当作认证通过。

## 测试

```bash
python3 -m unittest discover -s tls_smpc/tests -p test_coordination.py -v
TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover \
  -s tls_smpc/tests -p test_coordination.py -v
```

测试包括真实 2/3/4 方准备、非首节点中继、独立节点 CLI、连接保留、私有输出、
全体一致性、两份分别有效但内容不同的握手记录、消息重放、目标不一致、错误参与方
CA、节点缺席、控制阶段取消、MPC 运行中取消及一键演示。

ClientKeyExchange 和 EMS/PRF 已通过可选继续阶段接入。完整 Finished 与 MFL512
记录层由 [SESSION.md](../SESSION.md) 的会话后端组合调用。
