# HMAC-SHA256 与 TLS 1.2 PRF 的 N 方计算

这一阶段在原生运行底座上实现真正的布尔 MPC 密码运算。每节点只输入自己的 XOR
密钥份额；消息或 PRF seed 可以公开，也可以秘密共享。SHA-256、HMAC 和完整 PRF
迭代在同一次 EMP 电路内完成，中间值不输出。最终只向本节点返回一个 XOR 输出份额。

后续已增加有界 AES/GCM，见 [AEAD.md](AEAD.md)，以及完整实验会话
[SESSION.md](SESSION.md)。本原语后端的 TLS `capabilities()` 仍不可用；运算
完成不代表 SMS 认证成功。

新增 `sha256-public-prefix-suffix` 算法用于秘密 Finished transcript：label 编码
公开 SHA-256 链值及已压缩的完整块字节数，data 是剩余消息的本节点份额，key
为兼容原生输入布局保留的 1 字节占位份额。用 `transcript_hash.suffix_request`
构造输入，摘要仅返回本节点份额；不得把秘密前缀交给 Python 的公开压缩函数。

## 构建与演示

```bash
cmake -S . -B build -DTLS_SMPC_PARTIES='2;3;4'
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 \
  tls_smpc_crypto_circuit_test -j2

# 合成数据的一键真实 MPC 测试，默认 3 方 HMAC
bash scripts/local_tls_smpc_crypto_demo.sh --parties 3 --algorithm hmac
bash scripts/local_tls_smpc_crypto_demo.sh --parties 4 --algorithm prf
```

输出包含 `test_only: true`、`test_vector_verified: true`、参与人数、输出长度及耗时，
并明确 `tls_session_available: false`。PRF 演示使用公开的 48 字节派生测试向量。
测试编排器会汇总这些合成数据的输出份额做比对；参与方后端没有重构接口。
演示不接受真实密钥或任意消息参数。

默认使用额外 EMP 基址 38000，可用 `--base-port` 修改。默认超时 180 秒；完整密码
电路的运行时间和内存明显高于相等性诊断。已在本机验证 N=2/3/4；本次 48 字节 PRF
测试耗时随人数增加到数十秒，这不是性能保证。更大的输入、输出或 N 需要自行测量。
`--output-dir /tmp/crypto-run` 可保留测试材料，目录必须不存在。

保留目录中，公共 `operation.json` 描述本次运算，每个节点的 `crypto-input.json`
和 `derived.json` 分别保存该节点输入/输出份额，文件权限为 0600。整个测试目录及
测试 CA 私钥只属于测试部署者，不应作为真实节点的共同存储。

## 文件职责

| 文件 | 职责 |
| --- | --- |
| `crypto.py` | 不可变请求/结果、可见性、长度、操作摘要 |
| `crypto_backend.py` | 电路预检、原生执行、份额结果校验、逐节点 CLI |
| `native/crypto/circuit.cpp` | SHA-256 布尔门、电路内 HMAC 与 P_SHA256 |
| `native/smoke_test.cpp` | 与原有诊断共用的 EMP 翻译单元、秘密共享输出 |
| `native_backend.py` | 共用的进程锁、stdin、超时、取消和状态记录 |
| `crypto_demo.py` | 仅用于固定公开向量的测试编排 |
| `tests/crypto_circuit_test.cpp` | 独立测试目标：明文求值生成的同一电路 |
| `tests/test_crypto.py` | 契约、公开向量、真实 MPC、失败及 CLI 测试 |

`tls_smpc_crypto_circuit_test` 是单独测试程序，不链接进参与方二进制，运行时后端
不会调用它或 Python 的明文 HMAC/PRF 参考实现。

## Python 接口

调用方沿用现有 `SessionRequest`、`NodeConfig`、`EMPPortMap`。参与者必须使用相同
公共会话、操作序号、输入布局、公开字节和输出长度；每个节点只提供自己的秘密份额。

```python
from tls_smpc import LocalShare, PublicBytes
from tls_smpc.crypto import CryptoRequest, HMAC_SHA256, TLS12_PRF_SHA256
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.native_backend import default_binary

backend = NativeCryptoBackend(default_binary(session.cluster.party_count))
operation = CryptoRequest(
    session_id=session.session_id,
    participant_id=local.participant_id,
    sequence=0,
    algorithm=HMAC_SHA256,
    key=LocalShare("key", my_key_share),
    data=PublicBytes(public_message),
)
result = backend.compute(session, local, transport, operation)
my_output_share = result.share  # 只属于本节点，不是完整 HMAC

# 例如，以另一组本地秘密份额进行 TLS 1.2 PRF。
derivation = CryptoRequest(
    session_id=session.session_id,
    participant_id=local.participant_id,
    sequence=1,
    algorithm=TLS12_PRF_SHA256,
    key=LocalShare("secret", my_secret_share),
    data=PublicBytes(public_seed),
    label=b"test derivation",
    output_bytes=48,
)
derived = backend.compute(session, local, transport, derivation)
```

秘密消息/seed 用 `LocalShare("message", my_message_share)` 替换 `PublicBytes(...)`。
`key` 必须是本节点份额。密钥和数据的 slot 名称不可相同。`CryptoResult` 绑定
`operation_id`、`participant_id` 与输出长度，`repr` 不显示份额。

`operation.public_descriptor()` 公开算法、长度、slot、label、公开数据、session 和
sequence；不包含节点 ID 或秘密字节。所有参与者的 `operation_id` 应一致。公开任务
摘要进一步绑定完整会话、传输端口映射和生成电路的摘要；改变算法/数据布局/公开数据
会导致任务不一致并中止。

### v1 边界

| 项目 | 支持范围 |
| --- | --- |
| 参与人数 | 按 N 编译，电路构造上限为 64；实际集成验证 N=2/3/4 |
| 密钥/PRF secret | 1..256 字节，XOR 份额；超过 64 字节时在电路内先哈希 |
| HMAC 消息 / PRF seed | 1..1024 字节；公开或秘密共享 |
| HMAC 输出 | 完整 32 字节，不支持接口层截断 |
| PRF label | 0..128 ASCII 字节，按原样拼接，不自动添加 NUL 或长度前缀 |
| PRF 输出 | 1..128 字节，支持非 32 字节整数倍长度 |
| 电路 | 最多 4,000,000 个门；超出则在网络启动前拒绝 |

空密钥、空消息/seed 暂不属于此接口范围，明确拒绝；底层 HMAC 算法本身并无这一
限制。输入长度/可见性和结果长度都是公开信息。大长度组合还可能受电路门数限制，
可通过 `backend.plan(operation)` 先查询公开门数、AND 数与电路摘要。

字节按网络顺序映射到电路，SHA-256 内部使用 32 位模加；SHA 填充、HMAC 长密钥
预处理、PRF 的 A(i) 迭代和截断都在同一电路内定义。ipad/opad 的哈希前缀状态在
电路内复用。完整输出设置为 EMP `FlexOut(-1)`，不会公开完整 HMAC、PRF 或中间值。
接口仅导出其 XOR bit-share 部分，EMP MAC/Delta 不序列化到外部文件。

导出的份额可以作为后续独立运算的本地私有输入重新认证，但这不会证明调用方提交
的份额与上次输出相同。未来 TLS 状态机还需保证材料消费、用途与连续派生之间的绑定；
本模块尚不提供跨调用的认证份额句柄或完整握手状态机。

## 分节点 CLI 与状态

公共运算文件保存 `operation.public_descriptor()`。本节点输入文件只包含：

```json
{"key_share": "本节点密钥份额的小写十六进制", "data_share": ""}
```

`data_share` 对公开数据必须为空，对秘密数据必须是等长的小写十六进制份额。公共
描述中的 key/data 长度必须与本地输入相符。每个节点分别执行：

```bash
python3 -m tls_smpc.crypto_backend \
  --config /path/to/cluster.json \
  --node-config /path/to/node-1/node.json \
  --session-file /path/to/session.json \
  --transport-file /path/to/emp-ports.json \
  --operation-file /path/to/operation.json \
  --input-file /path/to/node-1/crypto-input.json \
  --output-file /path/to/node-1/derived.json
```

输出文件必须不存在，私有文件按 0600 创建。CLI stdout 仅含公开完成信息，不含
`share_hex`；原生 `--crypto` 的 stdout 是包含本节点份额的**私有 IPC 管道**，应只
通过桥接使用，不能重定向到公共日志。

运行记录位于 `state_dir/native-crypto/<session_id>/<sequence>/`，包括公开
`started.json`、`native.stderr` 和去除份额的 `result.json`。每个序号槽只消费一次，
即使更改算法/输入或上次失败也不能覆盖。序号用于唯一性，本阶段不强制连续递增。
节点锁与相等性诊断共用；本机同一状态目录内不能并行运行两个原生任务。

超时、取消、身份/任务不一致、非零退出或结果绑定错误均拒绝返回输出份额。取消会
回收子进程组。CLI 写输出文件失败时不会打印成功，但该次 MPC 的序号已消费；应用
应使用新会话 nonce 重试。状态目录应保留，删除/回滚状态不在防重放保证内。

## 测试与依据

```bash
# 离线：包括单独测试程序求值的公开密码向量
python3 -m unittest discover -s tls_smpc/tests -v

# 实际网络/MPC：需可监听本机端口，并先构建 2/3/4 方程序
env TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover -s tls_smpc/tests -v
```

验证覆盖 RFC 4231 六组完整 HMAC-SHA256 向量、SHA 填充边界、长密钥和多块消息、
OpenSSL/NIST 的 48 字节 PRF 向量、1/12/31/32/33/64/128 字节输出、公开和共享数据。
真实 MPC 覆盖 N=2/3/4 的 HMAC 与 48 字节 PRF、长密钥、共享 seed、派生份额再输入、
任务不一致、缺席超时、主动取消、重复操作和逐节点 CLI。

算法与向量来源：

- [FIPS 180-4：SHA-256](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)
- [RFC 4231：HMAC 测试向量](https://www.rfc-editor.org/rfc/rfc4231.html)
- [RFC 5246 §5：TLS 1.2 PRF](https://www.rfc-editor.org/rfc/rfc5246.html#section-5)
- [OpenSSL TLS PRF 测试数据](https://github.com/openssl/openssl/blob/master/test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt)

这些测试验证所实现运算的正确性及运行边界，不等同于对仓库 EMP 实现的完整密码学
审计，也不代表已完成网关 TLS 互操作。
