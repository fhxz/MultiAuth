# 公共 TLS-in-SMPC 接口、N 方配置与原生运行底座

本模块是 SMS / Email 未来共用的接口层。公共配置和基础接口只依赖 Python 标准库，不导入
`paper_auth`、`biometric_auth`。原生诊断通过独立构建目标复用仓库内 EMP 与 OpenSSL。

**当前可用：** 配置生成/校验、不可变数据对象、会话/操作摘要、本节点输入输出
校验、后端能力检查、抽象接口；以及独立的 N 方原生 MPC 诊断、节点 mTLS、任务绑定、
阶段屏障、超时/取消与本地会话消费记录。已构建并完成 2、3、4、5 方真实会话测试；
重复测试结果及一次初始化失败记录见 [TLS 基准说明](BENCHMARK.md)。
已接入真正的 N 方 HMAC-SHA256 与 TLS 1.2 PRF，结果只返回本节点 XOR 份额；
使用与测试说明见 [CRYPTO.md](CRYPTO.md)。
已增加 AES-128/GCM 电路、持久化密钥/nonce 上下文和受标签验证约束的解密份额输出，
见 [AEAD.md](AEAD.md)。当前消息上限 512 字节，AAD 上限 256 字节。
已增加独立的 N 方 P-256 ECDHE，使用 MP-SPDZ/MASCOT，共同生成临时私钥、
输出客户端公钥与本节点 premaster XOR 份额；见 [KEY_EXCHANGE.md](KEY_EXCHANGE.md)。
该后端另需 MP-SPDZ 运行时和编译依赖 gmpy2，接口层仍只依赖 Python 标准库。
已增加公共 TLS 1.2 握手解析与本节点服务端身份验证：固定协商策略、证书链/域名/
有效期、ServerKeyExchange 签名、消息顺序和 transcript，见 [handshake/README.md](handshake/README.md)。
此子模块额外依赖 `cryptography >= 41` 和 OpenSSL 3。
新增 [coordination/](coordination/README.md) 提供参与方全连接 mTLS、原始网关 TCP 中继、
多方握手一致性、ECDHE 调度及连接保留；默认结束于 `ecdhe_ready`。
新增 [KEY_SCHEDULE.md](KEY_SCHEDULE.md) 接入 ClientKeyExchange 与 EMS/PRF，
可继续至 `keys_ready`，输出本节点主密钥、AES 密钥和固定 IV 份额。
完整会话后端 [SESSION.md](SESSION.md) 已接入双方 Finished、秘密 transcript 哈希、
MFL512 记录层、分片读写和认证 EOF；真实多方客户端可与测试网关交换加密 HTTP 数据。
分阶段实验计划见 [SMS_EXPERIMENT_PLAN.md](SMS_EXPERIMENT_PLAN.md)。
TLS Handshake / Data Exchange 的各方流程、计时边界和 2–5 方测试入口见
[BENCHMARK.md](BENCHMARK.md)。其中明确区分当前 TLS 1.2 实现与论文 TLS 1.3 实验。

新增独立 [TLS 1.3 论文实验路径](paper/README.md)：本地 ECDH + MASCOT 点加、真正的离线/在线分离、
缓存 AES/GCM 状态和固定 SMTP STARTTLS 交易。它有单独的运行入口，未替换现有业务后端。

**尚未实现：** 完整 Email 认证业务和通用 SMTP/TLS 1.3 服务；SMS 模拟网关功能闭环见 `sms_auth/`。
`open_session(..., CollectiveTLSBackend(...))` 已可用；缺省后端或传入原始
`NativeBackend` 仍抛出 `BackendUnavailableError`。
原生诊断验证真实 EMP 计算及参与方间的 TLS 传输，不能作为联合 TLS 互操作或完整
SMS 认证验证。独立 HTTPS 测试网关见 `../test_services/`。

原生编译、一键演示、独立节点运行及失败处理见 [NATIVE.md](NATIVE.md)。

## 目录与使用

```text
tls_smpc/
  config.py        公共拓扑和本机设置
  contracts.py     会话、公开字节、本节点份额、读写请求与结果
  backend.py       后端能力和抽象 TLSBackend / TLSSession
  api.py           open_session 公共入口
  __main__.py      离线配置命令
  native_backend.py  原生进程桥接、取消、锁和会话状态
  native_transport.py  显式 EMP 多端口映射
  native_demo.py   测试证书/份额准备及本机启动
  crypto.py       HMAC/PRF 的本地份额接口
  crypto_backend.py  原生密码运算桥接与逐节点 CLI
  crypto_demo.py  仅使用公开向量的 MPC 密码测试演示
  aead.py / aead_backend.py  AES/GCM 请求、输出与逐节点 CLI
  aead_state.py   本节点密钥注册与加密 nonce 消费记录
  aead_demo.py    公开 AES/GCM 向量的真实 MPC 演示
  key_exchange.py / key_exchange_backend.py  P-256 ECDHE 契约与 MASCOT 逐节点适配
  key_exchange_demo.py  独立 OpenSSL ECDH 对照演示
  key_schedule.py / key_schedule_backend.py  EMS 主密钥和通信密钥派生
  records.py / transcript_hash.py / session_backend.py  完整实验 TLS 会话
  session_demo.py  一键实验和独立节点入口
  handshake/       公共握手编解码、固定策略、证书/签名验证与服务端消息状态机
  coordination/    N 方控制通道、网关 TCP 中继、摘要一致性与 ECDHE 调度
  native/         可按 N 编译的 C++ MPC 诊断
  config/          三方本机、三方分布式、本机身份设置示例
  tests/           接口契约、原生边界及可选真实网络集成测试
```

从项目根目录执行：

```bash
# 现有三方示例；不会验证端口可达性或启动进程
python3 -m tls_smpc validate-config --config tls_smpc/config/local.json

# 同时校验本节点身份和路径格式；不要求占位证书已经存在
python3 -m tls_smpc validate-config --config tls_smpc/config/local.json \
  --node-config tls_smpc/config/node-1.example.json

# 可生成 2、3、4、5 等 N 方配置；输出文件必须不存在，父目录必须存在
python3 -m tls_smpc generate-config --parties 4 --base-port 32000 \
  --output /tmp/tls-smpc-four-parties.json
python3 -m tls_smpc validate-config --config /tmp/tls-smpc-four-parties.json

python3 -m unittest discover -s tls_smpc/tests -v
```

`generate-config` 不指定 `--output` 时打印可直接保存的 JSON。校验命令退出码 0
仅代表配置有效；输出始终注明 `backend_status: not_implemented`。失败退出码为 2。

## 公共 N 方配置：tls-smpc-cluster/v1

所有节点使用同一份公共配置。仅接受下列字段；未知字段和重复 JSON 键会报错。

| 字段 | 约定 |
| --- | --- |
| schema | 固定 `tls-smpc-cluster/v1` |
| cluster_id | 集群名称；不等同于拓扑摘要 |
| participation | 固定 `all`，要求 N 方全部参与 |
| relay_id | 某个现有参与方的 id，仅指定外部 TCP 报文转发角色 |
| participants | 至少两个节点，数组顺序就是参与方顺序 |
| participants[].id | 唯一节点 ID |
| participants[].index | 严格按 1..N 连续排列；拒绝布尔数值 |
| participants[].host | 其他节点可连接的 IPv4，不能为 0.0.0.0 |
| participants[].control_port | 未来节点间认证控制通道端口 |
| participants[].mpc_port | 未来 MPC 传输入口端口 |
| participants[].tls_server_name | 节点证书的独立、小写 ASCII DNS 身份 |

`N = len(participants)`，接口中以 `cluster.party_count` 读取，不另外存储一个容易
不一致的 `party_count` 字段。重复 ID、证书身份、控制/MPC 端点和无效中继均拒绝。
不同主机可使用相同端口；同一主机上的端口必须互不冲突。IPv6 暂不属于 v1 格式。
本机生成器为每节点分配两个连续端口，越过 65535 时拒绝生成。
分布式示例的 192.0.2.x 是文档地址，实际运行需替换。

这里的 `mpc_port` 定义的是**单个传输入口**，后续后端需要在该入口多路复用或
显式扩展版本化端口配置。它不是现有 EMP `NetIOMP` 的 `mpc_base_port`，不能直接
套用其多通道端口公式。当前原生诊断采用单独的 `tls-smpc-emp-port-map/v1`
配置显式列出基址并推导多通道端口；不会监听这里的 `control_port` / `mpc_port`。
新增的 MASCOT ECDHE 后端使用每个节点的 `mpc_port`，其证书与监听约束见
[KEY_EXCHANGE.md](KEY_EXCHANGE.md)。

`cluster_digest` 是完整公共配置的规范 JSON SHA-256，包含顺序、地址、端口、
身份和中继。它用于一致性绑定，不是授权证明。配置校验不探测真实端口占用、
NAT 映射或多网卡/通配监听造成的操作系统层冲突，启动器以后仍需检查。

## 本节点配置：tls-smpc-node/v1

每台机器只保存自己的 `node-*.json`，不把全部节点私钥配置放入公共集群配置。

| 字段 | 用途 |
| --- | --- |
| participant_id | 必须属于公共集群 |
| listen_host | 本机绑定的 IPv4，可以是 0.0.0.0 |
| peer_ca_file | 验证其他参与方身份的 CA |
| cert_file / key_file | 本节点证书和私钥路径 |
| gateway_ca_file | 验证外部 HTTPS / SMTP 网关的信任根 |
| state_dir | 本节点原生运行锁及一次性会话消费记录；未来联合 TLS 状态也需持久化 |

所有相对路径按**该 node JSON 所在目录**解析，不依赖运行命令的工作目录。
路径不进入公共摘要；配置加载不会读写这些文件，不会生成证书/状态目录。
真实后端启动前必须检查证书、密钥匹配、权限、信任链、节点身份及本机可绑定地址。
参与方 CA 与外部网关 CA 分开，不能默认互相信任。

## 接口与数据边界

```python
from tls_smpc import (
    load_cluster, load_node, Target, SessionRequest, open_session,
    PublicBytes, LocalShare, WriteRequest, ReadRequest,
)

cluster = load_cluster("tls_smpc/config/local.json")
local = load_node("tls_smpc/config/node-1.example.json", cluster)

target = Target(
    host="127.0.0.1", port=34443, server_name="sms-gateway.example.test",
    connection_mode="direct_tls",
    tls_profile="tls12-ecdhe-rsa-aes128-gcm-sha256-mfl512-v1",
)

# 占位的公开任务标识/nonce，实际由业务协调层生成并向全体节点分发。
# 不要让每个节点各自生成不同 nonce；每个新会话使用新的随机 nonce。
request = SessionRequest(cluster, "sms", "a" * 64, "b" * 64, target)
print(request.session_id)  # 公开绑定，无秘密份额

# 先按 SESSION.md 使用本机 MASCOT/EMP 配置构造 CollectiveTLSBackend。
session = open_session(request, local, backend)
```

TLS profile 是后端注册的完整、不可变密码策略标识。完整实验会话要求新 MFL512
profile；原始无 MFL profile 仅用于准备/派生诊断。服务端必须确认对应参数，
不能只按名字匹配后静默降级。接口没有关闭证书验证的选项。

`SessionRequest` 绑定 API 版本、完整拓扑、application、task_id、nonce、目标 host/
port/证书名/连接方式/TLS 策略和超时。task_id 与 nonce 均为 64 位小写十六进制。
`task_id` 应由业务层绑定用户、凭据、注册版本和认证轮次；不要传入手机号、邮箱
或秘密验证码。`session_id` 为上述公共数据的摘要，节点私有路径不参与计算。

真实后端的读写方式为：

```python
# local_fragment 必须来自本节点已有份额；这里不会生成或收集其他节点份额。
outgoing = WriteRequest(
    request.session_id, local.participant_id, 0,
    (PublicBytes(b"public-prefix:"), LocalShare("payload", local_fragment)),
)
outgoing.validate_for(request, local.participant_id)
receipt = session.write(outgoing)
receipt.validate_for(outgoing)

incoming = ReadRequest(request.session_id, 1, max_bytes=16384)
result = session.read(incoming)
result.validate_for(incoming, local.participant_id)
# result.share 是本节点 XOR 份额，不是解密后的明文。
session.close()
```

写入采用有序片段：`PublicBytes` 对全体公开，`LocalShare` 只包含本节点的一份
等长字节 XOR 份额。拼接、编码、HTTP 长度与模板由业务适配层事先确定；接口不
自动序列化手机号/验证码，也不把普通 XOR 份额当作带 MAC 的内部份额。后续后端
必须通过恶意安全输入协议导入这些份额。

`public_descriptor()` 包含公开片段和秘密片段的名称、长度、编码，不含秘密字节。
各节点的随机份额不同，但公共操作摘要 `operation_id` 必须相同。它绑定会话、
读写类型、序号和布局。秘密值不应直接哈希进公共摘要，避免低熵值泄漏。
实际份额的一致使用/真实性仍由 MPC 与业务存储机制保证。

v1 读取**只输出本节点份额**，没有默认公开完整 HTTP/SMTP 响应的接口。需要公开
状态码时，后续应在 MPC 中解析并设计明确的字段公开接口。长度、EOF、公开模板、
目标域名、参与方拓扑和通信时序不保密。单次读写上限为 1 MiB，可分多次进行。
`repr` 隐藏份额字节，但这不是防泄漏边界；不要用 `dataclasses.asdict` 或调试日志
转储私有对象。所有输入/输出都只能交给本机对应后端。

## 后端必须履行的约定

`TLSBackend.capabilities()` 描述真实后端 API 版本、支持的参与人数列表、TLS profiles
及连接模式。固定编译 N 的后端应只声明其真实 N，例如 `(3,)`。公共入口在调用后端
前检查能力与本地成员身份；N 不匹配时明确拒绝，不自动改成两方或减少参与者。
配置层支持 N>=2，不代表存在支持任意 N 的 TLS 密码实现。

`TLSSession` 实现需遵循以下约定；本实验的范围与安全限制详见 SESSION.md：

1. `open_session` 完成全部身份验证、任务一致性检查和联合 TLS 握手后才能返回。
   N 方缺席、摘要不一致、证书错误或密码协议失败均中止。
2. 状态为 OPEN -> CLOSED / ABORTED，结束后不能继续读写。失败不得转换成认证成功。
3. read/write 共用从 0 开始严格递增的应用操作序号。拒绝重复、跳号、乱序、跨节点
   和跨会话输入；每个会话串行执行。不把它与 TLS 内部记录序号混用。
4. 在接受输出前完成全部 MPC 完整性/MAC 检查和相应 TLS 记录验证。write 成功仅
   表示该次发送操作完成，不证明短信已送达或用户已认证。
5. read 输出本节点份额，可短读；只有经过认证的 TLS 关闭才返回 EOF。未经认证的
   TCP 截断必须中止，不能冒充干净 EOF；空的非 EOF 结果无效。
6. 使用请求中的超时上限，失败后清理本节点资源，不留下可复用的会话密钥或材料。
   close 为幂等清理；abort 为尽力清理，不能清除已消费会话的记录。
7. 本地 `state_dir` 中持久化一次性会话和材料消费状态。仅有摘要不具备防重放能力。
8. 中继只能转发报文，不汇总密钥/消息份额。所有参与者独立确认外部目标身份与
   握手一致性；应用必须先授权公共任务及目标，摘要不提供授权或恶意代码隔离。

`direct_tls` 表示连接后直接联合握手。`smtp_starttls` 是为 Email 预留的契约：
后端/SMTP 适配器需共同维护同一个连接，在允许的公开 SMTP 前导与 STARTTLS 响应后
进行联合握手，并在 TLS 内重新进行必要协商。TLS 成立前禁止发送邮箱、挑战或凭据。
不得因升级失败降级为明文；当前没有传入任意裸 socket 或“已经验证”布尔标志的接口。
只有未来能力声明明确支持该模式的后端才可接收此请求。

上述规则是完整联合 TLS 后端的验收要求。当前原生诊断仅落实其运行与传输基础，
`session_backend.CollectiveTLSSession` 提供显式实验实现，缺省后端仍报错。

## 下一阶段接入

独立 HTTPS 测试网关、原生运行底座、HMAC/PRF、有界 AES/GCM 和 P-256 ECDHE 已经具备，
本节点的公开握手报文及服务端身份验证、外部连接中继、多方握手一致性与 ECDHE 调度也已实现。
ClientKeyExchange、EMS、Finished 和有界记录层已接通 `open_session()`。
独立 [sms_auth/](../sms_auth/README.md) 已实现实验份额预置、节点服务和 CLI，并通过
本模块执行联合 TLS 探测，并使用新增的原生定向私有输出生成节点专属预期响应。
已接通秘密短信请求、回执校验和用户响应验证闭环。私有输出使用 `PrivateCryptoRequest`，
按集群一基索引指定 `recipient_index`；非接收方返回空值，既有 `CryptoRequest` 仍输出份额。
公共电路还提供 `bytes-equal-v1`（输出 16 字节份额布尔值，最后一字节为 0/1）；
SMS 专用 `sms-http-request-v1` 格式化电路位于 `sms_auth/native/http.h`，始终返回请求份额。
SMTP 服务器是 Email 的外部角色，不属于 N 个认证参与者。两个认证模块均可复用
此接口，不能让业务 SDK 在单节点恢复完整秘密。
# EMP 提前预处理入口（实验）

`preprocessing.PreparedCrypto` 支持为一个**公开描述已经确定**的 crypto 操作提前运行
真实 EMP setup/independent/dependent 预处理。N 仍来自公共 cluster，并要求使用对应
N 的原生二进制。材料保存在有界存活时间的工作进程内；不序列化 C++ 对象、不导出
MAC/Delta。只有 `consume()` 才会向原生进程发送本节点秘密输入。

```python
from dataclasses import replace
from tls_smpc.preprocessing import PreparedCrypto
from tls_smpc.contracts import LocalShare

# template 的公开描述、输入长度及输出接收方已经约定；秘密位置可用零占位。
with PreparedCrypto.prepare(session, local, transport, template, lease_seconds=600) as handle:
    # 此处已 READY；实际秘密输入可以在这之后才产生。
    operation = replace(template, key=LocalShare(template.key.slot, fresh_local_key_share))
    result = handle.consume(operation)
```

所有参与节点须以相同顺序准备及消费。公开描述变化、过期、重复消费、取消、失败均
不能重用材料。重启后的本地状态不会恢复已准备进程，须使用新会话/批次。
三方真实测试覆盖新鲜输入、私有输出、过期、取消、缺少节点及复用拒绝。

`PreparedAead` 已提供应用记录的提前准备，真实公开输入在线传入并在电路内检查一致性。
握手与 MASCOT 尚未接入此提前准备接口。
SMS 的独立进程演示及当前边界见 [认证前预处理设计](../sms_auth/OFFLINE_EXECUTION_PLAN.md)。


## 有限实验的系统初始化

`tls_smpc.runtime.NativeRuntime` 将常驻原生进程、认证通信通道、线程池和基础 OT
上下文放到每轮应用预处理之前。N 来自 `init_session.cluster`（当前构建支持 2/3/4 方），
`lanes` 指每节点最多同时持有的预处理任务数，与参与者数量不同。

```python
from tls_smpc.runtime import NativeRuntime, CURRENT_RUNTIME

# 每个参与者在自己的进程内调用；全部参与者须并发执行相同初始化计划。
# init_session 使用本次实验独有的 nonce，local/transport 均为本节点现有配置。
runtime = NativeRuntime(init_session, local, transport, lanes=5)
token = CURRENT_RUNTIME.set(runtime)
try:
    # 原有 PreparedCrypto.prepare / PreparedAead.prepare 接口自动使用运行时。
    # 每轮准备和消费的调用顺序仍须由参与者一致约定。
    with PreparedCrypto.prepare(session, local, transport, template) as handle:
        result = handle.consume(operation)
finally:
    CURRENT_RUNTIME.reset(token)
    runtime.close()
```

只有公共图与引擎上下文复用；每轮认证比特、三元组、标签和混淆表仍新鲜生成。
秘密 CMPC 数组仍按任务分配，不跨轮复用内容。基础 OT 随机流持续推进，不重载种子；
失败通道整个销毁，实验结束后不保留状态。保持默认安全参数和认证检查；该工程改动
没有提供额外的形式化安全证明。模块可供 SMS/Email 共用，不依赖 SMS 业务字段。

系统初始化、TLS 会话初始化、每轮材料清单及计时说明见
[SMS 预计算说明](../sms_auth/PRECOMPUTATION.md)。
