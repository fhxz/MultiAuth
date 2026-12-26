# 完整 TLS 1.2 联合会话（实验阶段 2）

本阶段实现真实 N 方 TLS 握手、秘密 Finished 校验、应用数据加密收发和正常关闭。
`open_session(request, local, CollectiveTLSBackend(...))` 仅在证书、双方 Finished
及多方一致性检查通过后返回 `TLSSession`。联合客户端不使用普通 HTTPS 客户端替代 MPC。
这仍是论文对比实验的 TLS 1.2 改编实现，不是论文 TLS 1.3 的等价复现，也不是完整 SMS 认证。

## 协议和数据边界

完整会话使用新 profile：`tls12-ecdhe-rsa-aes128-gcm-sha256-mfl512-v1`。
固定 TLS 1.2、P-256、RSA-SHA256、AES-128-GCM、EMS；无压缩、恢复、客户端证书或
重协商。服务端必须确认 `max_fragment_length=512`，否则中止。旧无 MFL profile
仍用于准备/派生诊断。缺省后端和原始 NativeBackend 不提供完整会话。

流程：服务器身份验证/ECDHE → ClientKeyExchange/EMS → Client CCS/加密 Finished
→ Server CCS/加密 Finished → 秘密摘要、PRF 和相等性检查 → 全体确认 → OPEN。

- Finished 和应用明文保持份额。公开 transcript 的完整 SHA-256 块在 Python 中
  压缩，剩余公开尾部加秘密 Client Finished 在原生 SHA-256 电路内哈希。摘要继续
  作为份额输入 PRF；整个 16 字节 Server Finished 用 MPC 比较，只有相等性公开。
- 明确公开两个 4 字节固定 IV（GCM nonce 的非秘密部分），以及标签验证成功后的
  2 字节 TLS alert。主密钥、AES 密钥、Finished 和应用明文不公开。控制协议限制
  公开用途，不能通过该接口公开任意应用数据。
- 每方向独立 64 位记录序号，AAD 绑定序号、类型、版本、明文长度。客户端显式
  nonce 使用序号；服务端显式 nonce 允许其他标准编码，但拒绝重复值。
- 每条记录最多 512 字节。长写入拆成多条各自认证的 TLS 记录；接收支持短读及
  本节点缓存份额，不把一条 GCM 密文任意切开分别验证。AEAD 电路上限扩展为
  8,000,000 门；数据上限 512 字节，AAD 上限仍为 256 字节。
- read/write 共用从 0 开始的连续应用操作序号。API 消息上限仍为 1 MiB；大消息
  可能因 MPC 开销达到操作超时。各节点必须调用相同操作序列。
- 只有经过认证的 close_notify 返回 EOF。裸 TCP 截断、标签错误、意外 CCS、
  不支持的握手消息或其他 alert 都中止。认证标签检查前不返回明文份额。

新增模块：`session_backend.py`（会话编排）、`records.py`（记录格式）、
`transcript_hash.py`（公开前缀压缩）及原生 SHA-256 秘密后缀算法。

## 构建和运行

此次修改了电路，必须重建对应 N 的程序，继续使用既有 MP-SPDZ/MASCOT 运行时：

```bash
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 \
  tls_smpc_crypto_circuit_test tls_smpc_aead_circuit_test -j2
bash scripts/local_tls_smpc_session_demo.sh --parties 3
```

也可使用 2、4 方。支持 `--base-port 42000`、`--emp-base-port 35000`、
`--timeout 600`、`--spdz-home /path/to/mp-spdz-0.4.3`。N 来自集群配置，二进制必须
按对应 N 构建；配置接受更多 N 不表示已验证所有人数。

脚本启动独立测试网关，执行真实 MPC 握手，发送公开 GET /health，各节点只接收
自己的响应份额，验证 EOF 后关闭。输出包含 tls_handshake_completed、响应长度、
authenticated_eof 和本机耗时。演示不重建响应，因此不声称解析出 HTTP 200；
测试另以公开数据验证响应内容。不会发送短信。
演示耗时未分离全部预处理和在线计算，不能直接当作论文性能数据。

## 独立节点部署

```bash
python3 -m tls_smpc.session_demo --parties 3 --prepare-only \
  --output-dir /tmp/tls-session-experiment
python3 -m test_services.sms_gateway serve --port 34443 \
  --cert-file /tmp/tls-session-experiment/gateway/server.pem \
  --key-file /tmp/tls-session-experiment/gateway/server.key \
  --api-key-file /tmp/tls-session-experiment/gateway/api-key.txt \
  --state-dir /tmp/tls-session-experiment/gateway-state \
  --handshake-timeout 600 --request-timeout 600
```

另外 N 个终端分别运行，将 node-1 改成对应节点：

```bash
python3 -m tls_smpc.session_demo --node-dir /tmp/tls-session-experiment/nodes/node-1
```

只向每个节点分发自己的目录，不分发 issuer、网关状态或其他节点私钥。输出目录
必须不存在；会话消费后，下一轮生成新目录/会话，不删除旧状态后重放。
网关 request-timeout 默认仍为 5 秒，实验显式调大以容纳 MPC。真实服务商的超时
可能更短。SMTP STARTTLS 尚未实现。

## Python 接口

```python
from pathlib import Path
from tls_smpc import open_session, PublicBytes, WriteRequest, ReadRequest
from tls_smpc.config import load_cluster, load_json, load_node
from tls_smpc.native_backend import load_session
from tls_smpc.native_transport import EMPPortMap
from tls_smpc.key_exchange_backend import MASCOTTransport
from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.session_backend import CollectiveTLSBackend

directory = Path('/tmp/tls-session-experiment/nodes/node-1')
cluster = load_cluster(directory / 'cluster.json')
local = load_node(directory / 'node.json', cluster)
request = load_session(directory / 'session.json', cluster)
backend = CollectiveTLSBackend(
    default_spdz_home(),
    MASCOTTransport.from_dict(load_json(directory / 'mascot-transport.json'), cluster),
    directory / 'mascot-credentials',
    EMPPortMap.from_dict(load_json(directory / 'emp-transport.json'), cluster),
)
session = open_session(request, local, backend)  # 全体节点并行调用
try:
    message = b'GET /health HTTP/1.1\r\nHost: sms-gateway.example.test\r\nConnection: close\r\n\r\n'
    session.write(WriteRequest(request.session_id, local.participant_id, 0, (PublicBytes(message),)))
    sequence = 1
    while True:
        result = session.read(ReadRequest(request.session_id, sequence, 512))
        # result.share 只用于本节点后续 MPC，不汇集其他节点份额。
        sequence += 1
        if result.eof:
            break
    session.close()  # 各方共同发送 close_notify，幂等
finally:
    if session.state not in ('CLOSED', 'ABORTED'):
        session.abort('application_cleanup')
```

write 可混合 PublicBytes 与 LocalShare。HTTP 格式和秘密响应解析由业务层负责。
认证网关收到请求不等于短信送达，更不等于用户认证成功。

## 生命周期和实验限制

握手共用原始截止时间，之后每次 collective read/write/close 开始新的同长度超时。
单会话串行执行。失败/超时终止本机原生进程、关闭连接并释放节点锁；关闭会清理
本会话 AES 密钥注册项，中止时在原生进程退出后重试清理。会话消费记录保留。
SIGKILL/断电不保证恢复或清理，Python/SQLite/操作系统不保证可验证的秘密擦除。

跨 MASCOT/EMP 调用的 XOR 份额重新输入尚无完整恶意输入一致性证明；功能测试
不等于论文全协议恶意安全证明。没有生产账户管理、高可用、并发队列或自动重试。
普通 TLS 用于参与方控制通道及外部服务端；联合客户端密码运算执行真实 MPC。

## 测试

```bash
python3 -m unittest tls_smpc.tests.test_session.SessionContractTests -v
TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest tls_smpc.tests.test_session -v
```

覆盖 SHA-256 块边界、MFL/OpenSSL 协商、512 字节 GCM、2/3/4 方完整握手、秘密
片段发送、分片/短读、正常 EOF；Finished/应用标签篡改、Finished 不匹配、裸 TCP
截断、操作超时，以及独立节点 CLI 和一键演示。仅测试程序重建公开测试向量。

依据：[RFC 5246](https://www.rfc-editor.org/rfc/rfc5246.html)、
[RFC 5288](https://www.rfc-editor.org/rfc/rfc5288.html)、
[RFC 6066 §4](https://www.rfc-editor.org/rfc/rfc6066.html#section-4)。
