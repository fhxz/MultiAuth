# TLS 1.2 公共握手解析与服务端身份验证

本模块实现握手的第一个阶段：生成 ClientHello，逐节点独立解析和验证从
ServerHello 到 ServerHelloDone 的公开报文，输出已验证的服务端临时公钥和
transcript 摘要。代码位于独立的 `tls_smpc/handshake/`，SMS 和后续 Email 可复用。

| 文件 | 作用 |
| --- | --- |
| `codec.py` | TLS 明文记录及握手帧编解码、分片重组、长度和资源限制 |
| `policy.py` | 固定 ClientHello、协商参数与扩展验证 |
| `verification.py` | 网关信任根快照、证书链/用途/域名/有效期与 RSA 签名验证 |
| `state.py` | 消息顺序、原始 transcript、本节点验证结果和 ECDHE 请求转换 |

**当前结果是本节点对服务端握手报文的验证结果。** 模块不建立 TCP 连接、不实现
多方报文广播或一致性协议、不调用 MPC、不发送 Finished。它不代表完整 TLS 会话
已经建立，`open_session()` 仍抛出 `BackendUnavailableError`。

## 固定策略

- TLS 1.2、`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`、P-256、未压缩 EC 点。
- TLS 签名只提供 SHA-256 + RSA PKCS#1 v1.5；证书 RSA 密钥限制 2048..8192 位。
- ClientHello 携带 SNI、supported_groups、ec_point_formats、signature_algorithms、
  extended_master_secret（EMS）和初始 renegotiation_info；要求服务端确认 EMS
  及空的初始安全重协商标识。携带标识不表示允许随后重协商。
- 只接受完整握手，无会话恢复、ticket、客户端证书认证、压缩或 TLS 版本回退。
  拒绝重复扩展、未提供的服务端扩展、错误协商值和不支持的消息类型。
- 服务端叶证书必须有非 CA BasicConstraints、digitalSignature KeyUsage、
  serverAuth EKU 和匹配的 DNS SAN；不回退到 CN。支持完整左侧单标签通配符
  （例如 `*.example.test`），不支持部分标签或跨层通配符。

证书路径交给 OpenSSL 3 的 `verify -x509_strict -auth_level 2 -purpose sslserver`
处理，同时检查域名和当前有效期。仅使用明确配置的网关 CA 快照，关闭默认 CApath
及 CAstore；不会因为服务端附带一个根证书就信任它。未知关键扩展和无效中间链失败。
此阶段没有实现 OCSP/CRL 吊销查询，亦不自动联网获取中间证书。

ServerKeyExchange 签名验证覆盖原始
`client_random || server_random || ServerECDHParams`；P-256 点的编码、曲线参数、
坐标范围和曲线方程也必须通过验证。证书有效与签名有效缺一不可。

## 使用

依赖 Python 3、OpenSSL 3 CLI 和 `cryptography >= 41`；当前环境已有这些依赖。
迁移到新的 Python 环境时可安装：

```bash
python3 -m pip install -r tls_smpc/requirements-handshake.txt
```

每个参与者分别执行以下逻辑。`session`、`local` 沿用公共 TLS-in-SMPC 配置。

```python
from tls_smpc.handshake import HandshakeState, Phase, ServerVerifier

verifier = ServerVerifier.from_file(local.gateway_ca_file)
handshake = HandshakeState(
    session, local.participant_id,
    client_random=agreed_fresh_client_random,  # 所有节点一致的、新生成的 32 字节随机值
    verifier=verifier,
)

client_records = handshake.client_records()
# 后续中继必须发送这些确切字节，并向所有节点转发相同的原始服务端记录。
# 以下是对未来中继输入的消费方式；本模块本身不创建连接。
for chunk in received_server_record_chunks:
    handshake.feed(chunk)

verified = handshake.verified_server()  # 只有完整、无尾部残留的服务端消息序列才返回
agreement = verified.agreement_digest
# 后续多方控制层先确认各节点 agreement 相同，再启动 ECDHE。
request = verified.key_exchange_request(sequence=0, context_id=agreed_fresh_context_id)
# request 可传给已有 MASCOTKeyExchangeBackend.exchange(...)
```

不能让每个参与者独立生成不同的 client_random；应先共同确认本次会话使用的公开
随机值，并保证每次新握手更新。网关 CA 与参与方 mTLS CA 仍是两个独立信任域。
一个握手对象只验证一次服务端消息序列；任何错误进入 ABORTED，不可重新使用。

状态顺序为：

```text
expect_server_hello → expect_certificate → expect_server_key_exchange
→ expect_server_hello_done → server_flight_verified_locally
任一步失败 → aborted
```

`feed()` 可接收拆散的 TCP 字节，也能处理多个握手消息合并在一个 TLS 记录、单个
握手消息跨记录等情况。`verified_server()` 检查记录和握手缓冲区都已完整消费。
握手阶段收到 Alert、CCS、应用数据、重复/乱序消息、提前 EOF 或尾部不完整数据
都会失败。超出本阶段的数据应由后续完整握手状态机接管，目前直接拒绝。

资源上限为：每个明文记录 16 KiB、每条握手消息 256 KiB、累计服务端记录 512 KiB、
证书最多 8 张且单张 DER 不超过 64 KiB，单次 OpenSSL 证书验证超时 10 秒。
整体网络等待超时留给后续连接层实现。

## 摘要与安全边界

- `transcript` 保存原始握手消息，包括各消息 4 字节头，不包括 TLS 记录头。
  摘要不随 TCP/记录分片方式改变，不通过重新序列化消息计算。
- `VerifiedServerFlight` 是不可变的本地结果；其 `agreement_digest` 绑定会话、
  Client/Server random、服务端公钥、transcript、叶证书、信任根快照和策略摘要。
  participant_id 不进入公共摘要，因此相同输入的 N 个节点可得到相同绑定。
- 该摘要只提供未来一致性协议的输入。本模块尚不发送消息，也不证明其他节点已经
  验证。其他节点必须独立运行验证器，不能直接接受中继传来的“验证成功”标记。
- 生成的 `KeyExchangeRequest` 绑定会话、节点及已验证公钥和原始 transcript。
  原有 ECDHE 原语仍能被单独调用，因此必须由后续编排层保证正确调用顺序。
- 这里的 transcript 截止 **ServerHelloDone**，用于 ECDHE 任务绑定。
  **它不是 EMS 的 session_hash。** EMS 派生主密钥需要继续把 ClientKeyExchange
  纳入 transcript；Finished 也必须使用相应阶段的完整握手摘要，不能复用当前摘要。
- 握手验证暂存的只有公开证书和报文；证书验证不导入服务端或客户端私钥，也不处理
  premaster 份额。TLS 会话确立前不得发送手机号、验证码或 SMTP 凭据。

## 验证与后续工作

```bash
# 包含实际 OpenSSL 服务端 MemoryBIO 互操作，不需要 TCP 监听
python3 -m unittest discover -s tls_smpc/tests -p test_handshake.py -v

# 另启动独立短信测试网关，取得其真实服务端握手并由三个本地验证器分别检查
TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover \
  -s tls_smpc/tests -p test_handshake.py -v
```

测试覆盖分片/合并、精确 transcript、2/3/4 个验证器一致性、ECDHE 请求转换、
中间证书链、SAN/用途/期限/信任根、弱密钥、未知关键扩展、签名和点篡改、协商降级、
EMS 缺失、乱序/重复消息、长度限制、证书验证超时以及失败后禁止复用。
网关探测仅进行到 ServerHelloDone，不表示完成联合 TLS 或发送短信。

[coordination 模块](../coordination/README.md) 已实现中继连接与 N 方握手一致性控制：
维持同一外部 TCP 连接，分发原始报文，各节点独立验证并核对一致后协调调用 ECDHE。
下一步接入 ClientKeyExchange、EMS/PRF、Finished 和完整加密记录层。

协议参考：[RFC 5246](https://www.rfc-editor.org/rfc/rfc5246.html)、
[RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.html)、
[RFC 7627](https://www.rfc-editor.org/rfc/rfc7627.html)、
[RFC 5746](https://www.rfc-editor.org/rfc/rfc5746.html)。
