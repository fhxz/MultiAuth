# N 方 AES-128 / AES-128-GCM

本阶段提供真实 EMP 布尔电路的 AES-128 单块加密、GCM 加密和认证解密。所有节点只
输入自己的密钥份额。GCM 加密公开可发送的密文和标签；解密仅在标签有效时向每个
节点返回它自己的明文 XOR 份额。它仍不是完整的 TLS 记录层或 SMS 认证。

## 构建与一键验证

```bash
cmake -S . -B build -DTLS_SMPC_PARTIES='2;3;4'
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 \
  tls_smpc_aead_circuit_test tls_smpc_crypto_circuit_test -j2

# 单块 AES 的真实三方测试
bash scripts/local_tls_smpc_aead_demo.sh --parties 3 --mode aes

# GCM 加密 + 认证解密；支持 2、3、4 方
bash scripts/local_tls_smpc_aead_demo.sh --parties 3 --mode gcm
```

成功输出 `test_only: true`、`test_vector_verified: true` 和
`tls_session_available: false`。默认 EMP 基址 41000，可用 `--base-port` 修改。
默认每次 MPC 超时 180 秒。演示不接受真实密钥/消息，只运行固定公开测试向量；
只有测试编排器汇总这些合成结果的份额进行对照。

`--output-dir /tmp/aead-test-run` 可保留材料，目录必须不存在。生成的公共会话、
端口映射、操作描述可供节点共享；每个节点目录中的私钥、`aead-key.json`、私有
输入、解密输出和 `state/` 只能交给该节点。测试 CA 的私钥仅由测试部署者保留。
默认临时目录在演示结束后清理，真实部署必须保留节点状态。

## 接口与密钥上下文

`aead.py` 定义 `AeadRequest` / `AeadResult`；`aead_backend.py` 提供
`NativeAeadBackend.import_key()`、`plan()`、`compute()` 和逐节点 CLI。
底层代码位于 `native/crypto/aes128.cpp`、`gcm.cpp`、`boolean.h`。

参与者事先约定同一个公开的 64 位小写十六进制 `key_id`，每个节点只导入自己的
16 字节密钥份额。不能让各节点分别生成不同 key_id。密钥上下文绑定完整集群、
本节点、用途及本地份额；重复导入相同上下文是幂等操作，不会重置 nonce 记录。

```python
from tls_smpc.aead import AeadRequest, GCM_ENCRYPT, GCM_DECRYPT
from tls_smpc.aead_backend import NativeAeadBackend
from tls_smpc.native_backend import default_binary

# session/local/transport 沿用原生运行底座；key_id、nonce、AAD 由全体节点事先约定。
backend = NativeAeadBackend(default_binary(session.cluster.party_count))
backend.import_key(session.cluster, local, key_id, my_key_share, purpose="gcm")

encrypt = AeadRequest(
    session.session_id, local.participant_id, 0, key_id, GCM_ENCRYPT,
    data=my_plaintext_share, secret=True, nonce=nonce, aad=public_aad,
)
sealed = backend.compute(session, local, transport, encrypt)
# sealed.ciphertext / sealed.tag 是公开字节；sealed.share 为 None。

decrypt = AeadRequest(
    session.session_id, local.participant_id, 1, key_id, GCM_DECRYPT,
    data=sealed.ciphertext, secret=False, nonce=nonce,
    aad=public_aad, tag=sealed.tag,
)
opened = backend.compute(session, local, transport, decrypt)
my_plaintext_share = opened.share  # 只属于本节点，禁止收集真实节点的全部份额。
```

AES 单块测试采用 `purpose="aes-block"`，运算模式 `AES128_BLOCK`，输入恰好 16 字节，
nonce/AAD/tag 均为空，输出始终是本节点份额。GCM 用途的密钥不能用于原始 AES 单块
接口，反之亦然。加密和单块 AES 输入可使用 `secret=False` 明确声明公开数据；GCM
解密的密文必须公开。data 的 `repr` 始终隐藏字节。

PRF 产生的本地输出份额可按相同公开偏移切出 16 字节，注册为新 AEAD 密钥上下文。
这仅是材料接口，不代表已经完成 TLS 密钥交换、TLS key-block 布局或握手状态绑定。

## nonce 与状态管理

`state_dir/aead-private.sqlite3` 保存**本节点的密钥份额**和已预留的加密 nonce，按
0600 创建。它不是加密数据库，应使用该节点自己的受保护存储，不能作为公共日志
或分发给其他节点。程序拒绝读取权限对组/其他用户开放的数据库。

GCM 加密开始前，在 SQLite 事务中排他插入 `(key_id, nonce)`，提交后才启动 MPC。
即使计算超时、身份校验失败、取消或子进程退出，该 nonce 也永久保持已消费状态。
换 session/sequence、换后端实例或重启进程不能绕过这一记录。同一本地密钥份额
不允许以另一个 key_id 再次导入，也不允许给既有 key_id 替换密钥。

这项保护依赖保留本地状态和正确的密钥供应：删除/回滚数据库、在另一份状态目录
运行，或者对同一个完整密钥重新生成不同 XOR 份额，都不在该机制的检测范围内。
不要将重新共享同一密钥当作“新密钥”重置 nonce。未来握手状态机仍需管理方向性
流量密钥和密钥生命周期。

解密不消费加密 nonce。相同密文可以在新操作中再次验证，TLS 记录顺序/重放处理
仍由未来记录层负责。本阶段只拒绝重复消费同一 `(session_id, sequence)` 操作槽，
不强制操作序号连续递增。

`state_dir/native-aead/<session_id>/<sequence>/` 保存公开任务、stderr 和结果状态。
状态 JSON 不保存密钥或输出份额；加密产生的公开密文/标签可以保存。排他运行锁、
超时、取消、进程回收复用原生运行底座。失败的操作槽不可覆盖，预留 nonce 不回收。

## 认证解密的输出约束

GCM 标签在 MPC 内比较全部 128 位。电路输出一位公开有效性；每一位明文都与该
有效性做 AND。无效标签的电路只产生零值的份额，不产生可重构的未认证明文。
原生执行器还会在无效标签时中止，不输出 `share_hex` 成功记录，Python 抛出
`SessionAbortedError`，CLI 不创建结果文件。

因此，认证失败后的保护不只依靠 Python 隐藏输出；即使绕过 Python 读取电路的
份额输出，失败分支也没有明文。标签有效性、消息长度、nonce、AAD、密文和标签
是公开信息。此处的有效性只描述 GCM 标签，不是用户认证通过。

## 逐节点 CLI

先准备本节点的私有密钥文件 `{"key_share":"32位小写十六进制份额"}`，然后导入：

```bash
python3 -m tls_smpc.aead_backend import-key \
  --config /path/to/cluster.json --node-config /path/to/node-1/node.json \
  --key-id '替换为全体约定的64位十六进制key_id' \
  --key-file /path/to/node-1/key.json --purpose gcm
```

运算公共文件保存 `operation.public_descriptor()`。本地输入文件只有 `data_share`：
秘密消息是本节点的小写十六进制份额，公开数据时为 `""`，密钥从本地注册表读取。

```bash
python3 -m tls_smpc.aead_backend compute \
  --config /path/to/cluster.json --node-config /path/to/node-1/node.json \
  --session-file /path/to/session.json --transport-file /path/to/emp-ports.json \
  --operation-file /path/to/operation.json --input-file /path/to/node-1/input.json \
  --output-file /path/to/node-1/output.json
```

输出文件必须不存在，按 0600 创建。加密输出包含 `ciphertext_hex`/`tag_hex`；单块 AES
和成功的 GCM 解密输出只包含本节点 `share_hex`。stdout 只打印公开完成信息。
认证失败、异常或写文件失败均不打印成功。底层 `--aead` 是私有 stdin/stdout IPC，
应通过桥接调用；不要把原生 stdout 接到公共日志，也不要绕过注册表直接提交密钥。

## v1 范围与测试

| 项目 | 范围 |
| --- | --- |
| AES 密钥 | 16 字节 XOR 份额，固定 AES-128 |
| GCM nonce / tag | 12 / 16 字节，固定长度 |
| 消息 / AAD | 消息 0..512 字节、AAD 0..256 字节，支持空值和非整块消息 |
| 参与人数 | 按 N 编译；构造上限 64，已实际验证 2、3、4 方 |
| 资源限制 | 最多 8,000,000 个门；可先调用 `plan()` 查看规模 |

这里的 512 字节是当前计算接口上限，不直接处理 16 KiB TLS 记录。
完整实验后端要求服务端协商 MFL512，长应用消息拆成多个独立 TLS 记录；不能把
多个 GCM 调用拼成同一条记录。TLS nonce/AAD、序号和密钥方向由 SESSION.md
描述的会话后端管理。

```bash
python3 -m unittest discover -s tls_smpc/tests -v
env TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover -s tls_smpc/tests -v
```

测试覆盖 FIPS AES 向量、GCM 已知向量、OpenSSL EVP 随机/边界对照、空消息、部分块、
AAD、四类篡改及失败分支零输出、实际 N=2/3/4、nonce 跨会话拒绝、超时与取消后的
nonce 保留、CLI 私有输出和失败不落盘。独立明文电路求值器仅存在于测试目标，
参与方执行路径不会调用 OpenSSL 的明文 AES/GCM 来代替 MPC。

依据：[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)、
[NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)、
[TLS 的 AES-GCM 约定](https://www.rfc-editor.org/rfc/rfc5288.html#section-3)。
测试通过不等同于对现有 EMP 协议实现完成密码学审计。

完整握手和 HTTPS 网关互操作已由 [SESSION.md](SESSION.md) 的显式后端接入。
本原语后端自身不提供 TLS 会话，SMS 业务还未打通。
