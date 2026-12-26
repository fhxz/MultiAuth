# SMS 认证实验模块（阶段 3–6）

## TLS 1.3 有限进程实验

```bash
python3 -m sms_auth.prototype_benchmark --tls-backend paper13 --parties 3 \
  --rounds 3 --warmup 0 --timeout 1800 --output-dir /tmp/sms-paper13-three-rounds
```

执行一次短信确认注册及三次成功认证，检查每次提交后重放被拒绝。默认复用同一条真实
TLS 1.3 连接；挑战、私有响应、HTTP 格式、回执比较和记录电路均使用每轮新材料。
初始化、握手离线、注册前业务/记录离线、注册在线、每次认证离线/在线分别报告。
注册在线包含初次 TCP/TLS 在线握手；后续认证在线使用已经建立的连接。所有在线计时
包含模拟收件人读取挑战、计算并返回各节点响应，以及客户端收到全部节点结果。

此入口复用现有 SMS 业务和 HTTP 格式，通过 `paper_tls.py` 调用公共 `PaperSession`。
手机号、API key、挑战和应用密钥仍保留为各节点自己的份额；网关是独立 OpenSSL 进程。
网关仅在显式 `--paper-tls13` 实验模式关闭 tickets 并按 47 字节拆分回复，匹配 L=5。
TLS 控制端口为原控制端口加 1000，TLS EMP 使用 25000 起的独立端口段；不要并行启动
TLS 微基准或另一个 SMS 实验。旧服务和默认实验入口仍使用原来的 TLS 1.2 后端。

保留现有较长 HTTP 报文和 256 位挑战，报告实际发送/回复字节数；不声称它与论文
298 字节 SMS 请求等长。无真实运营商投递与人工输入时间，也未完成全协议恶意安全证明。
性能模式省去逐任务 fsync 和诊断同步，异常后全部材料作废，不支持崩溃恢复；
`--diagnostic` 可恢复这两项诊断行为。没有省略 MAC、TLS Finished 或 GCM 校验。

**优化实验入口：** `python3 -m sms_auth.prototype_benchmark --parties 3 --output-dir /tmp/sms-prototype`。
使用独立计算进程、持久 TLS、真正提前执行的应用电路预处理；统一注册与认证的计时
策略。运行方式、边界与论文差异见 [PROTOTYPE.md](PROTOTYPE.md)。下文继续保留服务基线。
系统初始化分离与预计算材料清单见 [PRECOMPUTATION.md](PRECOMPUTATION.md)，
本次同版本三方对照见 [EXPERIMENT_RUNTIME_20261120.md](EXPERIMENT_RUNTIME_20261120.md)。
此前三方实测及瓶颈分析见 [EXPERIMENT_RESULTS_20261120.md](EXPERIMENT_RESULTS_20261120.md)。

本模块已完成手机号/API key 的实验份额预置、独立节点服务和客户端 CLI，接入公共
`tls_smpc` 接口；已实现秘密挑战、节点专属预期响应、秘密 HTTP 请求、联合 TLS 投递、
网关回执验证和用户响应的一次性验证。仅在全体节点接受用户响应后返回
`authentication_complete: true`。这是独立模拟网关上的功能闭环，不发送运营商短信；
`phone_ownership_verified` 仍为 false，不将本地模拟收件箱当作真实手机号所有权证明。
完整实施顺序见 [SMS_EXPERIMENT_PLAN.md](../tls_smpc/SMS_EXPERIMENT_PLAN.md)。

2026-11-19 新增完整注册确认和离线 TLS 预建连接：`prepare-tls` 在注册/认证前完成
真实握手，`register` 暂存手机号并调用认证流程发送一条联合验证码，`respond` 在三方
验证通过后才返回 `registered`。后续新一轮成功验证返回 `authenticated`。
一键运行 `python3 -m sms_auth.three_stage_benchmark --parties 3 --output-dir /tmp/sms-offline-tls`，
计时和手动调用见 [THREE_STAGE_BENCHMARK.md](THREE_STAGE_BENCHMARK.md)。以下旧 demo
继续使用 v1 实验预置用户，保留现场握手基线。

## 快速运行

在项目根目录运行；复用现有 Python 环境（包括 `cryptography`）和 OpenSSL：

```bash
# 预置合成实验用户，启动独立网关和 3 个节点，客户端检查全体节点，最后退出各进程
bash scripts/local_sms_auth_demo.sh --parties 3

# 额外通过节点服务运行真实两方 MPC / TLS 联合会话
bash scripts/local_sms_auth_demo.sh --parties 2 --probe-tls

# 真实三方 MPC：生成秘密挑战，分别私有输出节点预期响应
bash scripts/local_sms_auth_demo.sh --parties 3 --begin-challenge

# 完整闭环：真实 MPC/TLS → 独立模拟短信网关 → 收件人客户端 → 全体节点验证
bash scripts/local_sms_auth_demo.sh --parties 3 --authenticate
```

`--probe-tls` 和 `--authenticate` 使用现有 MP-SPDZ/MASCOT 运行时和对应 N 的 `tls_smpc_native_N` 二进制，
构建方式见 [SESSION.md](../tls_smpc/SESSION.md)。2/3/4 方配置均可使用；N 必须匹配
原生程序编译人数，不能只修改配置就把两方程序变成三方程序。预置工具支持 2..16 方，
超出已验证的 2/3/4 方需要另行构建和验证。

`--begin-challenge` 同样需要对应 N 的原生程序，但不需要 MP-SPDZ 计算或运行网关服务。
它与 `--probe-tls` 互斥；本步骤尚不发送短信。
阶段 4–5 扩展了原生私有输出、格式化和相等性电路，从旧版本升级后需先重建：

```bash
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 -j2
```

默认只检查配置，不执行 MPC。`--output-dir /tmp/sms-experiment` 可保留实验材料，
目标目录必须不存在。还可设置 `--base-port`、`--emp-base-port`、`--service-base-port`、
`--gateway-port`、`--timeout` 和 `--spdz-home`；默认端口分别为 42000、35000、46000、34443。
探测中的耗时包含 MPC 预处理等开销，不能直接作为论文在线性能数据。

## 独立进程运行

先准备一个只包含 E.164 手机号的文件，例如实验用的 `+12025550123`，然后在可信的
离线实验初始化环境执行：

```bash
python3 -m sms_auth.provision --output-dir /tmp/sms-experiment \
  --username alice --phone-file /path/to/phone.txt --parties 3
```

这是实验 dealer：初始化时知道完整手机号和模拟网关 API key，并产生所有份额；
不属于分布式注册协议，也不能放在任一认证节点上作为在线注册服务。
API key 由独立测试网关初始化器随机生成，仅用于该模拟网关。当前不接真实短信供应商。

启动一个独立网关进程：

```bash
python3 -m test_services.sms_gateway serve --port 34443 \
  --cert-file /tmp/sms-experiment/gateway/server.pem \
  --key-file /tmp/sms-experiment/gateway/server.key \
  --api-key-file /tmp/sms-experiment/gateway/api-key.txt \
  --state-dir /tmp/sms-experiment/gateway-state \
  --handshake-timeout 600 --request-timeout 600
```

在三个终端分别启动节点，替换 `node-1` 为对应编号：

```bash
python3 -m sms_auth.server --config /tmp/sms-experiment/nodes/node-1/sms-node.json
```

另一个终端运行客户端：

```bash
python3 -m sms_auth.client inspect \
  --config /tmp/sms-experiment/client/client.json --username alice
python3 -m sms_auth.client probe-tls \
  --config /tmp/sms-experiment/client/client.json --username alice
python3 -m sms_auth.client begin-challenge \
  --config /tmp/sms-experiment/client/client.json --username alice
```

`inspect` 要求全体 N 个节点可达，且部署、用户、预置批次、凭证编号一致。
`probe-tls` 先检查上述信息，再由各节点使用同一新轮次联合握手，发送公开
`GET /health`，保留各自的响应份额，验证 TLS 标签和关闭消息。它只报告握手、响应
字节数、认证 EOF 和本机耗时，不重建 HTTP 明文，也不声称已验证 HTTP 200 或短信送达。
`probe-tls` 不使用预置手机号/API key；这些份额由后面的 `send-challenge` 流程使用。

客户端至节点的 RPC 使用普通 mTLS，节点至网关使用真正的 TLS-in-SMPC。
客户端证书是实验操作者的 RPC 访问凭证，不是 SMS 因子；它由独立 CA 签发，节点间
控制通道证书不能替代它。测试证书有效期两天，过期后重新生成新实验目录。

## 文件与数据边界

| 文件 | 职责 |
| --- | --- |
| `config.py` | N 方部署格式、服务端口、网关目标、相对路径加载 |
| `provision.py` | 可信离线分片、隔离节点包和客户端证书生成 |
| `storage.py` | 仅加载本节点份额、进程锁、轮次消费记录 |
| `challenge.py` | 认证轮次、秘密随机贡献、MPC 定向响应与全体完成检查 |
| `codec.py` / `native/http.h` | 公开模板、秘密长度处理、HTTP 请求格式化电路 |
| `delivery.py` | 联合 TLS 投递、秘密回执校验、全体响应判定 |
| `protocol.py` | 有界 JSON RPC 和请求/响应绑定 |
| `server.py` | 独立节点服务，提供检查、挑战准备、投递及响应验证 |
| `client.py` | 并行联系全体节点，校验公开结果一致性 |
| `gateway.py` | 通过公共接口调用现有联合 TLS 后端 |
| `demo.py` | 一键进程编排和清理 |

生成的目录结构：

```text
sms-experiment/
  deployment.json                 # 公开部署配置
  client-issuer/                  # 离线操作者 CA；不分发
  client/                         # 操作者证书/私钥 + 公开配置；无认证份额
  gateway/                        # 独立网关证书/私钥/完整模拟 API key
  nodes/
    issuer/                       # 节点 CA；不分发
    node-1/                       # 只把这个目录分发给 node-1
      sms-node.json               # 相对路径入口
      deployment.json
      node.json                   # 公共 TLS-in-SMPC 节点配置
      emp-transport.json
      mascot-transport.json
      mascot-credentials/         # 本节点私钥 + 各节点公开证书
      sms-state/
        profiles/alice.json       # 仅本节点手机号份额
        credentials/gateway-api-key.json  # 仅本节点 API key 份额
        rounds/<round-id>/        # 请求及公开结果
          challenge-private.json # 挑战轮次才有：本节点挑战份额及自己的预期响应
          delivery-started.json  # 投递只尝试一次
          delivery-result.json   # 公开回执验证结果
          verification-started.json # 响应校验开始即消费轮次；不保存输入响应
          verification-result.json  # 全体接受/拒绝或中止结果
    node-2/ ...
```

手机号编码为 **17 字节**，API key 为 **129 字节**：一个秘密长度字节，加 ASCII 内容
和零填充；整段执行逐字节 XOR 分片。长度也在份额内，公开配置不保存手机号摘要。
请求组装在 MPC 中处理秘密长度/编码，不在 Python 中重建、去填充后再发送。
秘密文件以 0600 保存，节点存储目录为 0700。状态检查不会返回份额、手机号或 API key。

节点操作串行执行；重复轮次、失败后复用轮次、缺少参与方均不能得到成功探测结果。
失败的节点返回通用错误，底层异常和输入内容不会直接回传客户端。
这里没有生产队列、自动恢复、分布式事务、高可用或手机号注册确认。

## 阶段 4：秘密挑战和定向响应

`begin-challenge` 先检查全体节点的用户记录，再请求一个全新的认证轮次。
每个节点独立用 `secrets.token_bytes(32)` 产生本地随机贡献 `c_i`。挑战定义为
`C = c_1 XOR ... XOR c_N`，只在原生 EMP 电路内组合；各节点保存自己的 `c_i`。
挑战不通过控制通道公开，也不返回实验操作者。

本实验采用以下固定响应定义（实验接口选择，不声称与论文逐字节一致）：

```text
M_i = ASCII("mpcauth/sms/response/v1") || 0x00 || session_id[32 bytes] || uint32_be(i)
R_i = HMAC-SHA256(key=C, message=M_i)
```

`i` 是配置中从 1 开始的参与方索引。`session_id` 绑定部署摘要、用户名、预置批次、
凭证编号、完整有序集群、轮次编号、目标和超时。256 位挑战不等同于六位数字验证码；
用户端收到挑战后，按同样的公开上下文分别计算各节点响应。

公共 MPC 接口新增 `PrivateCryptoRequest` 和 `PrivateCryptoResult`。原生后端在
EMP `FlexOut` 内指定接收方；仅该节点获得 32 字节结果，其他节点的返回值为空。
接收方编号绑定操作摘要及电路摘要，非法编号和公开输出策略会被拒绝。
原有 `CryptoRequest` 继续返回各节点的 XOR 份额，TLS 密钥派生行为保持兼容。

每个节点按相同顺序执行 N 次 HMAC，保留自己的响应；各次运算后交换公开完成摘要。
完成后以 0600 写入 `challenge-private.json`，只含本地挑战份额和本节点预期响应，
再执行全体已保存检查。RPC 只返回公开轮次及 `awaiting_response`，不返回响应值、
挑战份额或这些秘密的哈希。原生运行日志也不保存私有输出。

`Store.load_challenge(round_id)` 是供后续本节点业务使用的接口；它同时校验请求、
成功状态、部署、用户、批次及节点绑定。写入秘密后发生失败、缺少结果文件或记录
属于其他轮次时均拒绝加载。失败请求仍消费轮次编号；客户端下一次使用新编号。
进程崩溃可能留下不可用的准备记录，不提供自动恢复或全体原子提交保证。

本阶段的 `awaiting_response` 表示预期响应已准备好，**不表示短信已投递**。
阶段 5 完成投递状态检查、响应比较及一次性消费后，才能返回认证成功。
重复运行命令会创建独立挑战轮次，不会重发原轮次。

功能实验仍沿用现有后端限制：多次 MPC 调用之间重新输入 XOR 份额，尚未提供抵抗
恶意节点跨调用替换贡献的完整一致性证明；也未声称完成论文全协议恶意安全证明。

## 阶段 5：短信投递与用户响应

在网关和全体节点已经运行时，客户端执行：

```bash
python3 -m sms_auth.client send-challenge \
  --config /tmp/sms-experiment/client/client.json --username alice
```

该命令依次执行 `begin_challenge` 和 `deliver_challenge`。输出包含 `round_id` 和
`nodes[0].details.delivery.request_id`。也可对阶段 4 生成的轮次单独投递：

```bash
python3 -m sms_auth.client deliver-challenge \
  --config /tmp/sms-experiment/client/client.json --username alice --round-id <round_id>
```

以**收件人模拟器**角色读取网关收件箱，将挑战保存为独立的 0600 文件：

```bash
python3 -m test_services.sms_recipient --state-dir /tmp/sms-experiment/gateway-state \
  --request-id <request_id> --output-file /tmp/sms-experiment/received-challenge.txt
python3 -m sms_auth.client respond \
  --config /tmp/sms-experiment/client/client.json --username alice --round-id <round_id> \
  --challenge-file /tmp/sms-experiment/received-challenge.txt
```

不指定 `--challenge-file` 时使用不回显的交互输入。不要把挑战放在命令行参数中。
收件人工具只运行在用户/测试操作者一侧；认证节点没有读取收件箱的接口。
一键 `--authenticate` 演示用独立收件人和客户端进程完成上述步骤，终端不打印挑战。

实现边界如下：

- 格式化电路输入手机号、API key 和挑战的本地份额，验证秘密 ASCII 字符集、长度和
  零填充，在电路内生成完整 HTTP 请求份额。手机号字符串后使用 JSON 空白填充，
  API key 后在秘密位置插入 CRLF 和 `X-Pad` 头，挑战转为 64 位十六进制字符串。
  默认网关名字下请求固定 510 字节；目标名字更长时长度随公开名字变化。无秘密长度公开。
  非法秘密编码生成无法通过网关凭据验证的固定长度请求，不允许注入任意 HTTP 字段。
- 各节点将请求份额直接传给现有 `TLSSession.write()`。网关是正常 TLS 服务端，可以
  看到手机号、API key 和短信内容；任一认证节点都没有这些完整值。
- 请求显式选择 `X-MPCAuth-Receipt: v1`。模拟网关只在首次持久化该 request_id 后返回
  固定 HTTP 201 回执。回执不含手机号或挑战；重复请求返回 409，不能再次认作新投递。
  原网关未选择该 profile 的 JSON/幂等接口保持原样。
- 客户端节点必须先验证 TLS 记录和认证 EOF，再在 MPC 中逐字节比较**完整** HTTP 回执
  与绑定 request_id 的期望值。只有最终相等性公开，HTTP 响应份额不被重建。
  错误状态、其他轮次、截断、附加数据或异常 JSON 均无法获得 `delivered` 状态。
  此处是显式的模拟服务商响应适配，不是通用 HTTP/JSON 解析器。
- 用户客户端根据收到的挑战计算每个 `R_i`，只把 `R_i` 通过 mTLS 发送给节点 i。
  节点首先要求本地投递回执已验证，再以 `hmac.compare_digest` 校验自己的预期响应。
  节点之间只交换接受/拒绝布尔值，并对全体结果达成一致；客户端要求全体响应一致。
  任一节点响应错误则全体返回 `rejected`；缺少节点或中止不能得到认证成功。

状态顺序为 `awaiting_response`（仅准备）→ `delivered` → 一次验证后
`authenticated` / `rejected` / 错误。投递尝试开始就记录一次性标记，失败也不能重投；
需使用新挑战轮次。一个格式合法且进入验证阶段的响应尝试，无论成功、错误或中止，
都消费该轮次；之后即使提交正确响应也会拒绝。验证前未投递、错误用户名及无效请求
会被拒绝，不替代投递或启动有效验证。验证结束删除本节点挑战/预期响应文件，消费标记
保留；崩溃即使留下秘密文件，也不能绕过消费标记重用。文件删除不代表可验证的介质擦除。

`respond` 成功退出码为 0；全体拒绝为 3；配置、网络、中止或重放错误为 2。
没有自动恢复、自动重发、运营商计费、真实送达回执或分布式原子提交。错误过程中网关
可能已收到短信；只要任一节点没有确认对应回执，全体认证就不能成功。节点记录投递
失败后应从新挑战开始；客户端连接中断不等于节点事务已经回滚。

## 迁移与 N 方配置

每个节点目录、客户端目录都可独立移动，其配置路径相对于配置文件所在目录解析。
复制项目后仍需保留 Python 模块结构和原生运行时；更换机器架构或构建环境时可能需要重编译。
可用 `--spdz-home` 指定移位后的 MP-SPDZ 路径。网关 CLI 中的路径需对应新目录；
`gateway/gateway.json` 是测试初始化器生成的说明文件，含初始化时绝对路径，服务不读取它。

部署到不同机器时，在预置阶段使用 `--cluster-file /path/to/cluster.json` 替代 `--parties`，
并设置 `--gateway-host`。集群格式复用 [公共配置](../tls_smpc/README.md)，包括各参与方
主机地址和 TLS 名称。`service_ports` 与参与方顺序对应，EMP、MASCOT、控制通道及
服务端口必须可达且不冲突。部署摘要绑定秘密记录，不能事后只修改某个节点的配置；
变更拓扑应生成新的实验目录和份额。

只分发各节点自己的目录；不要把整个初始化根目录、网关收件箱、issuer 私钥或其他
节点份额复制到认证节点。实验根目录是可信操作者材料，不能据此声称部署已经隔离。

## 测试与下一阶段

```bash
python3 -m unittest sms_auth.tests.test_sms -v
SMS_AUTH_NETWORK_TESTS=1 python3 -m unittest sms_auth.tests.test_sms.NetworkTests -v
bash scripts/local_sms_auth_demo.sh --parties 2 --probe-tls
python3 -m unittest sms_auth.tests.test_challenge.ChallengeContractTests \
  tls_smpc.tests.test_private_crypto.PrivateContractTests -v
TLS_SMPC_NATIVE_INTEGRATION=1 SMS_AUTH_NATIVE_TESTS=1 python3 -m unittest \
  tls_smpc.tests.test_private_crypto.PrivateIntegrationTests \
  sms_auth.tests.test_challenge.ChallengeIntegrationTests -v
python3 -m unittest sms_auth.tests.test_delivery.CodecTests -v
SMS_AUTH_DELIVERY_TESTS=1 python3 -m unittest sms_auth.tests.test_delivery.DeliveryIntegrationTests -v
```

离线测试覆盖合成输入的 2/3/4 方分片、固定长度、份额权限/身份绑定、独立目录迁移、
轮次消费、并发拒绝、客户端批次一致性和消息边界。网络测试运行独立节点进程和 CLI，
验证 2/3/4 方查询、未知用户拒绝、节点证书无法充当操作者证书、缺少节点时失败。

阶段 4 测试覆盖 2/3/4 方各接收方私有输出与 HMAC 参考值、非接收方空输出、原有份额
输出回归、秘密不进入公开日志、失败准备不可加载、重复轮次、缺少节点，以及独立进程 CLI。
测试中只对已知合成输入进行明文参考计算；运行代码没有挑战重建接口。

阶段 5 测试覆盖秘密字段长度/字符边界、请求注入拒绝、完整回执相等性、2/3/4 方
真实 MPC/TLS 投递及认证、一个节点响应错误时全体拒绝、未投递拒绝、重复投递和认证重放；
还验证有效 TLS 中的错误轮次回执不能用于认证，以及包含独立收件人和客户端进程的一键闭环。

阶段 6 的测量工具已实现，见 [BENCHMARK.md](BENCHMARK.md)。例如：

```bash
bash scripts/local_sms_benchmark.sh --parties 2 3 4 --repetitions 3 --warmup 1 \
  --output-dir /tmp/sms-benchmark
python3 -m sms_auth.regression --suite offline --output-dir /tmp/sms-regression
```

分别报告预置、原生预处理/在线计算、分层通信、网关处理和客户端墙钟时间。人工输入
未测量，不能用本地收件人模拟耗时替代；正式对比结果需按统一边界运行多轮实验。

## 认证前预处理（已实现挑战阶段）

现已增加真实 EMP 两阶段入口：提前准备并等待 READY，用户触发后才生成挑战贡献、
提交输入和一次性执行 online。三个独立节点的运行方式：

```bash
python3 -m sms_auth.preprocessing_demo --parties 3 --authenticate \
  --output-dir /tmp/sms-prepared-full
```

这条演示把提前准备的挑战接入现有完整认证流程；TLS 和 MASCOT 仍执行现场预处理，
不能将挑战阶段的亚秒在线耗时当作整个 SMS 的在线延迟。常驻节点另已提供
`prepare_challenge` / `begin_prepared_challenge` RPC，保留并一次性消费一批挑战材料。
原有 `send-challenge` 仍使用现场预处理。实现边界和后续改造见
[OFFLINE_EXECUTION_PLAN.md](OFFLINE_EXECUTION_PLAN.md)。

分别测量注册前 TLS 握手、完整注册确认、认证前离线准备，以及从认证请求到客户端
收到三方最终结果的完整在线延迟：

```bash
python3 -m sms_auth.three_stage_benchmark --parties 3 \
  --output-dir /tmp/sms-three-stages
```

输出目录必须不存在。计时边界、模拟短信的限制及实测数据见
[THREE_STAGE_BENCHMARK.md](THREE_STAGE_BENCHMARK.md)。
