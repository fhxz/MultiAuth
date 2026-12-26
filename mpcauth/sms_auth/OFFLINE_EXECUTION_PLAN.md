# SMS 认证前预处理：改造设计

状态（2026-11-19）：已实现公共 EMP 两阶段入口、挑战 HMAC 提前预处理，以及公共
`PreparedTLSSession` 真实连接预建立接口。注册和认证均可先完成整个握手（含 MASCOT），
保留连接到在线投递。TLS 应用记录、格式化和回执检查仍有在线预处理；不能称作
“全部预处理已前移”。离线预建连接会与网关交互，并非论文的纯 MPC 预处理。
新入口及注册确认流程见 [THREE_STAGE_BENCHMARK.md](THREE_STAGE_BENCHMARK.md)。
现有性能基线见 [PHASE_ANALYSIS.md](PHASE_ANALYSIS.md)。

## 已实现的第一条执行路径

`tls_smpc/preprocessing.py` 的 `PreparedCrypto.prepare()` 为已确定的公开操作描述启动
原生进程，完成 EMP setup、function_independent、function_dependent，经过全体同步
才返回 READY。该调用不向原生进程传输 key_share/data_share。
`consume()` 在用户请求阶段才提交秘密输入，执行真实 online，返回原有 XOR 份额或
节点专属私有结果。原生进程不循环执行，因此一次准备只对应一次 online。

材料保存在原生进程内存中，不写出包含 MAC/Delta 的对象快照。状态目录绑定 session、
operation sequence、circuit digest、N、节点及拓扑。提交输入前创建 consumed 标记；
错误绑定、失败、过期均不可重用。关闭会杀掉工作进程；Linux 下父进程退出也会杀掉
该原生进程。存活时间有限，进程重启后没有恢复材料的入口。

这是 exact-descriptor 接口：公开数据（包括会话标识）必须在 prepare 时已知。
它还不能给未来未知的 TLS nonce、摘要或回执密文生成通用材料。

```bash
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 -j2

# 只测 SMS 挑战：三个独立进程先全部 READY，再产生新鲜随机贡献并在线计算
python3 -m sms_auth.preprocessing_demo --parties 3 \
  --output-dir /tmp/sms-prepared-challenge

# 将准备好的挑战接入现有 TLS 投递和用户验证；TLS/MASCOT 此时仍现场预处理
python3 -m sms_auth.preprocessing_demo --parties 3 --authenticate \
  --output-dir /tmp/sms-prepared-full

python3 -m sms_auth.regression --suite preprocessing \
  --output-dir /tmp/sms-prepared-regression
```

输出目录必须不存在。`preprocessing-summary.json` 区分认证前准备墙钟、READY 后空闲
间隔、在线挑战墙钟；完整模式另给 `online_auth_wall_seconds`，从触发挑战一直计到
认证成功（包括现有节点服务启动，另列 startup 指标），不含后续重放负例检查。
三方工作进程各只加载自身节点包，收件人模拟器只在客户端侧运行。完整模式结束后
还检查全体节点均记录拒绝重放，而非把单纯网络异常当作重放保护成功。

此演示会事先选定用户和一个未使用的轮次。挑战随机贡献仅在全体 READY、收到在线
触发之后生成。常驻 SMS 节点现也提供 `prepare_challenge` 和
`begin_prepared_challenge` RPC，每个节点最多保留一批、绑定指定用户和轮次的挑战材料。
后者在材料缺失或不匹配时失败，不回退到现场准备。旧 v1 dealer 用户仍可运行现场
预处理基线；新注册的 v2 用户必须先调用 `prepare_tls`，在线不得重新握手。
新的[计时入口](THREE_STAGE_BENCHMARK.md)测量注册前握手、完整注册确认、认证前准备、
完整在线认证，服务启动不计入这些阶段。

这仍是实验用单批次接口，没有后台队列、自动补充或跨重启恢复。未消费材料默认
保留至多 600 秒；过期后不能使用，节点保留的句柄需要消费失败清理或重启释放。
注册由实验操作者提交手机号份额，再复用发送和响应验证接口完成模拟短信确认。
这不证明真实手机号所有权，也不提供部分注册失败的跨节点回滚。

2026-11-17 三方挑战单次实测：认证前准备 22.5066 秒，空闲 1.0005 秒，在线挑战
0.2763 秒；预置证书/份额 1.8728 秒另记。原始结果位于
`/tmp/sms-preprocessing-measured-20261117/preprocessing-summary.json`。这是挑战阶段的
结果，不是全 SMS 认证结果，也不是多轮平均值。

同日完整三方实测（另一次运行，不能与前述单轮相减计算精确收益）：认证前挑战准备
20.7767 秒，在线挑战 0.2785 秒，完整在线认证 133.1986 秒；其中联合 TLS 投递路径
132.3151 秒、服务启动 0.4705 秒、收件人模拟 0.0456 秒、最终验证 0.0723 秒。
全体认证成功，随后全体拒绝重放。结果位于
`/tmp/sms-preprocessing-full-20261117/preprocessing-summary.json`。
完整在线计时保留尚未前移的 TLS/MASCOT 预处理，没有从中人为扣除。

已有三方真实测试验证：全部准备完成后才生成秘密测试输入、三个接收方私有输出与
HMAC 参考值相同、非接收方空输出、错误绑定/过期/复用拒绝、取消正在等待的在线任务。
运行材料目录包含私有节点凭据，只分享公开 summary，不分享整个实验目录。

## 目标与边界

认证请求到达前，由参与节点共同生成一次性的 MPC 预处理材料；请求到达后绑定并消费
材料，完成挑战、TLS、投递和响应验证。不能以延后计时、提前计算完整认证结果或
重复使用已经消费的材料代替预处理。仍保留无预处理模式作功能和性能对照。

此次目标首先是把预处理从用户等待路径移出，不保证离线总成本自动降至论文数值。
0.914 秒仅是上一轮 MPC online 原语累计时间，不是该改造完成后的端到端承诺。

## 已核对的代码依赖

| 部分 | 当前执行位置与问题 | 可提前做的工作 | 在线必须保留的输入/工作 |
| --- | --- | --- | --- |
| EMP | `native/smoke_test.cpp` 每次新建 CMPC，连续执行 independent/dependent/online 后销毁 | 固定电路的初始化、认证位/相关随机量、混淆电路准备 | 输入份额、公开输入一致性、online 与输出检查 |
| 挑战 HMAC | `challenge.py` 的会话标识及节点编号目前编进电路常量 | 通用 HMAC 固定电路及各接收方的私有输出布局 | 新鲜挑战贡献、实际会话标识、实际节点响应 |
| TLS PRF | `crypto/circuit.cpp` 的公开 seed 使用常量导线 | 按 key/seed/输出长度确定的固定电路 | 握手摘要、server/client random、真实密钥份额 |
| Finished SHA256 | 公开前缀压缩状态和长度在构建时固化 | 固定长度布局的 SHA256 电路 | 本轮前缀状态、秘密 Finished、最终有效性 |
| AES-GCM | `gcm.cpp` 将 nonce/AAD/接收密文/tag 编入电路；按长度生成电路 | 给定公开长度上限的电路和相关随机材料 | 本轮 nonce、序号、AAD、密钥、密文及标签 |
| HTTP 格式化 | `sms_auth/native/http.h` 的模板含本轮 request_id | 固定模板布局、字符验证与秘密字段格式化电路 | 本轮 request_id、挑战及凭据份额 |
| 回执比较 | `codec.py` 的 expected receipt 绑定本轮 request_id | 固定长度相等性电路 | 实际解密份额及本轮期望回执 |
| MASCOT | `key_exchange_backend.py` 当前 live preprocessing；`p256.mpc` 保持固定程序 | 域/协议匹配的 triples、bits、输入掩码等 | 网关 ECDHE 点、任务绑定、实际运行及最终 MAC 检查 |

EMP 的 `FlexIn` 支持 public input（party=0），但当前桥接器把全部输入分配为各节点的
私有份额。改造公开输入还需要改桥接布局，并保持各方对公开值和电路版本的一致性检查。
`CMPC` 含动态数组、网络连接、线程池和指针；不能用原始内存转储或 pickle 作为材料格式。

MP-SPDZ 0.4.3 本地文档 `doc/preprocessing.rst` 支持 `-F`/`-f` 从文件读取预处理。
当前目录中未找到对应的预编译 `mascot-offline` 可执行文件，需配置真实预处理生成器；
不能用 Fake-Offline 或可信 dealer 输出的假 triples 做安全或论文性能结论。

## 实现分为四项

### 1. 固定电路与在线输入

为待分离原语增加固定布局模式。明确区分决定电路结构的静态参数和本轮在线值。
同样长度、同样输出接收方的两份不同输入必须得到相同 circuit digest；改变 N、长度、
算法或输出接收方必须改变类型/布局绑定。原有密码向量、私有输出和 OpenSSL 互操作
测试全部保持。暂不在这一项更换 SHA/AES 算法实现，以隔离改造错误与性能变化。

### 2. 公共预处理后端

放在 `tls_smpc` 公共层，供 SMS/Email 复用；N 来自 cluster，不硬编码三方。
建议新增一个 `preprocessing` 模块/包，而不让短信业务直接操作 EMP 内存。

```text
prepare(plan, local, batch_id) -> local_handle
status(local_handle) -> preparing | ready | reserved | consumed | aborted
consume(local_handle, online_request) -> 原有本节点结果类型
abort(local_handle) -> aborted
```

plan 绑定：协议/算法、N 和有序集群、参与节点、transport、二进制/电路版本、输入输出
布局、私有输出接收方、允许的使用类型、批次编号。句柄只引用本地材料，不包含可导出
的完整挑战、TLS 密钥或其他节点份额。

先用有界存活时间的原生工作进程持有真实 EMP 状态，在线输入仅在 consume 时发送。
需要内存预算和并发上限；若后续需要落盘，应显式设计仅包含必需状态的版本化格式并
测试加载后的认证检查，不序列化 C++ 对象地址。具体持久化方式不改变一次性语义。

MASCOT 使用独立材料目录，绑定 N、素数域、程序版本及本节点 MAC key；按程序实际
需求生成材料。文件读取的在线模式不能在材料不足时悄悄退回 live preprocessing。

### 3. SMS 接入与一次性消费

预处理由服务维护阶段触发。在线认证先确保全体 N 个节点拥有同一个可用批次，再把
批次绑定本轮并消费。将现有逐原语调用切换到对应本地 handle，保留全部投递、回执、
响应检查。不要通过预先发送验证码绕过在线认证流程。

状态流转：`PREPARING -> READY -> RESERVED -> CONSUMED`；任一失败进入 `ABORTED`。
启动 online 前持久记录已占用，失败、超时、崩溃都不能使材料回到 READY；不需要
生产级队列或自动恢复，但该一次性规则是密码协议正确性的必要条件。
没有 READY 材料时明确返回“材料未就绪”，不把现场生成的预处理隐藏在在线结果中。

### 4. 单独测量真实执行路径

```text
预处理启动 -> 全体 READY                 : offline_prepare_wall_seconds
READY 后空闲间隔                         : idle_seconds（不计入前后两段）
用户请求 -> 取批次 -> TLS/SMS -> 验证结束  : online_auth_wall_seconds
```

保留每个底层原语的 online 统计和加载/建连/控制开销。测试须证明：READY 时尚未输入
本轮挑战和网关数据；在线没有重新执行 EMP preprocessing/MASCOT live prep；每一份
材料最多用一次；未知/不匹配批次、缺少节点、材料不足、超时和重放均失败。

## 接近论文数据的后续工作

完成真实分离后，再以同环境、相同认证负载分别比较无预处理与提前预处理模式。
优先优化上一轮最大热点：四次 TLS PRF、AES S-box/GHASH、ECDHE 计算分工。
合并适当的任务、复用会话内 AES key schedule/GCM 数据，减少重复建连和重新输入；
不能复用一次性 MPC 随机材料。每项优化同时检查 AND 门数、通信量和实际墙钟时间。

论文表 II 的 SMS 离线/在线分别是 12.26/1.48 秒；已有 TLS 连接是 4.10/0.56 秒。
当前是 TLS 1.2 改编，尚无持久 TLS；若希望复现论文而非保留一个功能比较基线，还需
评估对齐 TLS 1.3、论文优化、报文长度及其 20 ms RTT 等实验条件。
持久连接必须实际保留并多次使用后测量，不能从短连接结果中减去握手代替。

依据：[MPCAuth §III、§V 和表 II](https://eprint.iacr.org/2021/342.pdf)。
