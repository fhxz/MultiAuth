# N 方 P-256 ECDHE

本模块共同生成临时私钥，公开客户端公钥，每个节点只取得自己的 32 字节
premaster secret XOR 份额。它属于 SMS / Email 共用的 `tls_smpc` 层。
采用 MP-SPDZ 0.4.3 / MASCOT 的 256 位素数域，固定 `secp256r1`（P-256）。
N 来自公共集群配置，适配器接受 2..16 方并按 N 编译缓存程序，要求全体参与。
真实网络测试覆盖 2、3、4 方；更大 N 尚未做性能验证。
原有 EMP HMAC/PRF/AES/GCM 保持原实现，通过 `xor-bytes/v1` 份额衔接。

**此原语尚未建立联合 TLS 连接，也未发送短信。** 新增的
[handshake 子模块](handshake/README.md) 已实现本节点的外部证书链、域名、
ServerKeyExchange 签名及服务端握手消息顺序验证；[coordination 模块](coordination/README.md)
已接入多方一致性和网关连接保留，完整握手与 Finished 仍待实现。
`transcript_digest` 只绑定任务一致性，不证明网关身份已经验证。
`open_session()` 仍拒绝调用。

## 文件

| 文件 | 作用 |
| --- | --- |
| `key_exchange.py` | 请求、结果、P-256 公钥校验、PRF 份额转换 |
| `key_exchange_backend.py` | 编译缓存、证书绑定、逐节点进程、超时/取消、防重放 |
| `native/crypto/key_exchange/p256.mpc` | 共同随机数、两次同私钥曲线乘法、私有份额输出 |
| `key_exchange_demo.py` | 测试部署及普通 OpenSSL ECDH 对照 |
| `tests/test_key_exchange.py` | 契约、2/3/4 方计算、失败路径和 PRF 衔接测试 |

## 运行

依赖 Python 3、OpenSSL、MP-SPDZ 0.4.3 编译器及 `mascot-party.x`。
P-256 编译另需 gmpy2，可以仅安装到本模块。从项目根目录执行：

```bash
python3 -m pip install --target tls_smpc/runtime/python \
  -r tls_smpc/requirements-key-exchange.txt
bash scripts/local_tls_smpc_key_exchange_demo.sh --parties 3
# 同样可使用 --parties 2 或 --parties 4
```

演示默认只读查找仓库已有的 `biometric_auth/runtime/mp-spdz-0.4.3`，不导入
生物认证代码、不修改其运行时或存储。独立安装可用 `--spdz-home` 或环境变量
`TLS_SMPC_SPDZ_HOME` 指定：

```bash
bash scripts/local_tls_smpc_key_exchange_demo.sh --parties 3 \
  --spdz-home /absolute/path/to/mp-spdz-0.4.3 \
  --base-port 41000 --timeout 180
```

缓存默认在 `tls_smpc/runtime/kex-builds/`，可用 `--cache-dir` 更改。
超时约束实际 MPC 子进程，不包括编译和证书准备。演示输出公钥、人数、耗时、
`openssl_reference_matches: true`，不打印私钥或秘密份额。
只有演示/测试协调器汇总合成测试份额，和普通 OpenSSL 服务端结果作比较；
真实部署必须逐节点调用，不能复用该汇总路径。

## 逐节点启动

生成合成测试目录，目录必须不存在：

```bash
python3 -m tls_smpc.key_exchange_demo --parties 3 --prepare-only \
  --output-dir /tmp/kex-test-nodes
```

在三个终端分别执行，更换 `node-1` 为对应节点。每个节点目录包含公共配置、
全部公开证书和自己的唯一私钥；不能将整个测试根目录分发给参与方。

```bash
python3 -m tls_smpc.key_exchange_backend \
  --cluster /tmp/kex-test-nodes/node-1/cluster.json \
  --session /tmp/kex-test-nodes/node-1/session.json \
  --node /tmp/kex-test-nodes/node-1/node.json \
  --transport /tmp/kex-test-nodes/node-1/mascot-transport.json \
  --credentials /tmp/kex-test-nodes/node-1/mascot-credentials \
  --operation /tmp/kex-test-nodes/node-1/operation.json \
  --spdz-home /absolute/path/to/mp-spdz-0.4.3 \
  --output /tmp/kex-test-nodes/node-1/ecdhe-result.json
```

输出文件以 0600 权限新建，包含本节点份额，不得进入公共日志。
标准输出只有公开状态和公钥。Python 调用可完全不落盘输出份额：

```python
from tls_smpc.key_exchange import KeyExchangeRequest
from tls_smpc.key_exchange_backend import MASCOTKeyExchangeBackend

request = KeyExchangeRequest(
    session_id=session.session_id, participant_id=local.participant_id,
    sequence=0, context_id=agreed_fresh_context_id,  # 64 个小写十六进制字符
    server_public_key=server_point,               # 04 || X(32) || Y(32)
    transcript_digest=agreed_transcript_digest,
)
backend = MASCOTKeyExchangeBackend(spdz_home)
result = backend.exchange(session, local, transport, credential_dir, request)
client_key_exchange_point = result.client_public_key
prf_key = result.as_local_share("premaster-secret")
# prf_key 直接作为现有 CryptoRequest 的 key；业务层不合并份额。
```

TLS 1.2 的 ServerKeyExchange 早于 ClientKeyExchange，可在取得并验证服务端
临时公钥后调用本接口。客户端公钥与 premaster 在同一次 MPC 中生成，避免两次
调用使用不同私钥。没有导入、恢复或复用临时私钥的入口。

## 算法与部署约束

1. 各节点检查服务端点的固定编码、坐标范围、曲线方程；拒绝压缩点、无穷点、
   越界点和非曲线点。P-256 cofactor 为 1。
2. 各方输入并公开相同任务摘要及服务端坐标，完整比较 256 位域元素。任务绑定
   会话、目标、N、拓扑、上下文、序号、transcript、证书和程序摘要。
3. MASCOT 内生成 256 个共同随机秘密位，检查 `1 <= d < n`。极小概率失败时
   中止并要求新上下文；不把 d 对坐标域素数 p 取模来代替群阶约束。
4. 使用 RCB 完整投影坐标加法，固定 256 轮同时计算 `Q=dG` 和 `S=dY_server`。
   不按秘密位分支，不在节点恢复 d。坐标为 `x=X/Z, y=Y/Z`。
5. 公开 Q；对 S.x 做精确全域位分解，按 TLS 的 32 字节大端编码重新 XOR 分享。
   私有输出只给对应节点。必须进程退出成功、完成 MASCOT MAC 检查后才接受结果。

通信使用公共配置中各节点的 `mpc_port`，不占用 EMP 多通道端口表。
MP-SPDZ 0.4.3 原生监听 **0.0.0.0**；本后端要求节点显式设置
`listen_host: "0.0.0.0"`，不会假装限制为回环监听。实验网络/防火墙负责限制
可达范围，连接仍需双向证书验证。

使用独立 `mascot-credentials`，证书身份为 `P0..P(N-1)`，对应配置索引 1..N。
公共 `tls-smpc-mascot-transport/v1` 绑定 participant_id、P 序号、PEM SHA-256。
每份证书要求独立公钥、自签非 CA 叶证书、唯一 SAN `DNS:P<i>`，Key Usage 为
`digitalSignature,keyEncipherment`。拒绝 CA、多身份、重复公钥，避免某个参与方
利用整个目录信任库签发或冒充其他身份。公共配置和指纹应通过可信部署渠道分发。
EMP 的普通 DNS 证书不能直接代用；演示 node.json 的 EMP 路径只是预留占位。

## 状态与搬迁

- 沿用节点锁。`state/key-exchange/contexts/<context_id>.json` 在联网前永久记录
  已消费上下文；`sessions/<session_id>/<sequence>/` 拒绝重复序号。失败、超时、
  取消后仍不可重用。重试需要新 context_id 和未使用的序号。
- 日志只保存公开配置、状态、公钥。临时工作目录 0700，私钥副本 0600；输入文件
  仅含公开参数。禁用 MPC 内存快照，正常结束、异常、超时、API 取消后清理临时
  目录。SIGKILL/断电可能残留该目录，但消费记录仍在，不能恢复旧操作。
  Python/操作系统不保证物理内存安全擦除。
- 防重放依赖保留本机状态；删除或回滚状态目录不在保护范围内。全体串通不在
  N-of-N 隐私假设内；没有掉线容错或门限降级。
- 缓存绑定源码、编译器、N、运行时二进制和生成程序，发现修改即拒绝复用。
  固定 Python hash seed，规范化 schedule 的诊断命令路径；不同目录下相同工具链
  可得到相同摘要。所有参与者须统一编译器和 MASCOT 二进制，包括 CPU 优化版本。
- 移动整个项目不会因源码绝对路径改变而改变协议摘要。单独移动 `tls_smpc` 时，
  另行提供 MP-SPDZ、gmpy2 和后续 EMP 二进制，并更新 `--spdz-home`/`--cache-dir`。
  既有证书和**消费状态**应一起迁移；相对配置路径按 JSON 所在目录解析。

## 测试与下一步

```bash
python3 -m unittest discover -s tls_smpc/tests -p test_key_exchange.py -v
TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover \
  -s tls_smpc/tests -p test_key_exchange.py -v
```

集成测试需要本机 TCP 监听；覆盖 2/3/4 方 OpenSSL 对照、三方份额直接接入 EMP
PRF、任务/服务端点不一致、证书限制、超时、取消、防重放、日志与临时文件清理。
另用普通 TLS 客户端仅提供 P-256，探测现有短信测试网关的 TLS 1.2 /
ECDHE-RSA-AES128-GCM-SHA256 支持；该探测不是联合 TLS 握手。

实现依据：[RCB 完整加法公式](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#addition-add-2015-rcb)、
[MP-SPDZ 文档](https://mp-spdz.readthedocs.io/en/latest/)、
[RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.html)。
外部连接中继与 N 方握手一致性控制已由 coordination 模块提供。
下一步把本模块结果接入 ClientKeyExchange、EMS/PRF、Finished，再和 AES/GCM 组成完整记录层。
