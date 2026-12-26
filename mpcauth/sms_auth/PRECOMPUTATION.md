# SMS 实验：系统初始化、预计算与在线计算

本说明对应 `sms_auth.prototype_benchmark --runtime-mode persistent`。
`--runtime-mode fresh` 保留逐任务启动进程、建立 EMP 连接和基础 OT 的对照路径。
两种模式使用相同电路实现、参与者数量、安全参数和检查，均生成新鲜预处理材料。
各轮独立生成会话标识；HMAC 公共常量不同可能造成少量门数差异。

## 生命周期

```text
部署实验环境（证书、配置、编译缓存；setup.json 中单独记录）
  → 系统初始化（N 方 × 5 个原生计算通道）
  → TLS 会话初始化（真实 TLS-in-SMPC 握手）
  → 注册预处理 → 用户开始注册 → SMS 确认 → 注册完成
  → 认证预处理 → 用户请求认证 → SMS 确认 → 认证完成
  → 重复认证，最后关闭连接和实验进程
```

每个通道对应一个常驻原生进程、两组相互认证的 EMP 网络通道、线程池以及
`FpreMP/ABitMP/IKNP` 上下文。每轮最多同时持有五个待消费任务；它不是将五轮
材料重复使用，也不是生产系统的常驻服务。进程在有限实验结束时退出。

N 来自经过验证的 `SessionRequest.cluster`，使用对应 N 的原生二进制；当前构建和
命令行支持 2/3/4 方。`NativeRuntime(..., lanes=5)` 的 lanes 是本地计算通道数量，
不是参与者数量。参与者集合、顺序、通信配置或本地身份变化必须新建运行时。

## 1. 系统初始化：可跨轮复用的部分

| 操作 | 保存的状态 | 生命周期 |
| --- | --- | --- |
| 原生程序探测、配置验证 | 程序描述、N、参与者与端口配置 | 本次运行 |
| 建立每个计算通道 | 独立进程、认证连接、线程池 | 本次运行 |
| 基础 OT 与预处理引擎初始化 | 各节点私有 Delta、基础 OT 种子、持续推进的 OT 扩展随机流 | 本计算通道 |
| 公共电路缓存 | 完整公共描述符对应的图；计划查询和实际执行共用构建结果 | 每通道最多保留一个 crypto 图和一个 AEAD 图 |

初始化尚不知道未来会话常量，因此公共图不是全部提前构建。首次遇到某个描述符时
构建，时间仍计入该轮预处理的 `public_plan_seconds`。缓存按完整描述符匹配，不能
忽略 HMAC 消息里的会话常量，也不保存输入份额、混淆表或预处理材料。

基础 OT 只在通道初始化时执行；后续使用同一对象持续推进随机流，绝不重新装载相同
种子并从头生成。任务串行占用各通道，每轮仍分配新的 CMPC 状态和生成新材料。
当前没有复用每轮 CMPC 的秘密数组或删除认证检查来获得速度收益。

原生通道使用初始化标识建立连接，再在每次操作开始时一致确认完整任务摘要。
本地及原生端都拒绝重复消费。任务失败或过期会销毁该通道；不序列化 OT 状态，
不恢复失败随机流，也不在实验中自动重建损坏通道。进程退出后所有未消费材料作废。
这些是实现约束与回归测试覆盖范围，不构成对上游协议跨会话安全性的形式化证明。

## 2. TLS 会话初始化：每条连接一次

执行原有的 TLS 1.2 握手、证书验证、MASCOT 密钥交换和 EMP 密钥派生等操作，
生成本连接的 TLS 密钥份额及记录状态。后续注册/认证复用连接，但记录序号持续递增。

这次运行时优化用于应用阶段的 PreparedCrypto/PreparedAead 五类任务。握手内部的
一次性任务仍走原路径，其基础 OT/MPC 材料成本全部保留在 `tls_setup_seconds`。
不能把这些成本再从每轮预处理时间里扣除。当前也没有增加跨记录 AES 扩展密钥或
GHASH 的 H 幂表缓存；它们仍属于相应 AES/GCM 电路中的计算。

## 3. 每轮预计算：为一次在线计算生成材料

每轮注册或认证都会准备以下五个电路任务：

| 任务 | 离线已知的内容 | 在线才提供/完成的内容 |
| --- | --- | --- |
| 批量 HMAC | 输出给哪些参与者、响应消息及会话标识、HMAC 电路 | 新鲜挑战 C 的份额，计算各节点 Ri |
| HTTP 请求格式化 | 字段长度上界、公共 HTTP 模板、request_id、合法性检查电路 | 手机号、API key、C 的份额；生成请求份额 |
| 网关回执比较 | 本轮完整预期回执和比较电路 | 解密后的回执份额；只公开是否相等 |
| TLS 请求 AES-GCM 加密 | 数据长度、密钥标识、公开输入布局、加密电路 | TLS 密钥份额、请求份额、真实 nonce/AAD；得到密文和 tag |
| TLS 响应 AES-GCM 解密 | 响应长度、密钥标识、公开输入布局、解密电路 | 密文/tag、真实 nonce/AAD 和密钥份额；验证后输出明文份额 |

AEAD 真实公开输入的跨节点一致性仍由电路检查，GCM 标签检查仍保留。
当前只做容量为五的任务槽，不预填充未来多个轮次的材料池；READY 表示本轮五个
任务已真实完成预处理，在线不静默回退到现场生成材料。

每个任务内，预计算还分为：

1. **公共计划与任务绑定**：验证描述符，构建或命中公共图缓存，确认电路摘要、
   会话、参与者和输入输出布局。此时没有在线秘密输入。
2. **每轮状态准备**：统计门数，分配本轮 wire/MAC/key/garbled-table 等数组。
   初始化模式下不再执行基础 OT；这部分剩余成本仍记录为 `emp.setup.seconds`。
3. **输入无关材料生成**（`function_independent`）：
   - 新鲜 wire labels 和随机掩码。
   - 用 OT 扩展生成认证 AND 三元组，执行生成过程中的检查、分桶/牺牲等步骤。
   - 生成输入及电路线所需的认证比特，执行一致性和认证检查。
   - 将输入线对应的材料放入本轮状态。
4. **电路相关预处理**（`function_dependent`）：按具体门拓扑传播认证关系，
   计算 AND 门相关的认证状态，并构建和交换本次计算的混淆表。
5. **发布 READY**：所有参与者完成该阶段后，持有材料等待消费；记录截止时间。
   等待用户的空闲时间单独计量，不计入纯预处理或在线计算时间。

所谓“输入无关”表示不需要知道在线输入，**不表示这批材料可以跨轮复用**。

## 4. 公式与材料关系

协议中的挑战由各节点在线生成贡献值并以 XOR 份额表示：

\[
C = C_1 \oplus C_2 \oplus \cdots \oplus C_N.
\]

节点 i 需要的响应为：

\[
R_i=\operatorname{HMAC}_{\mathrm{SHA256}}
(C,\ \mathrm{domain}\parallel\mathrm{session\_id}\parallel\mathrm{uint32\_be}(i)).
\]

离线只准备执行此函数的电路材料，不提前生成本轮 C 或计算实际 Ri。
在线电路将 Ri 定向输出给对应节点；用户收到 C 后自行计算并分别返回 Ri，
节点完成原有联合验证流程。注册只在此流程成功后确认。

认证比特的概念关系为（不同实现内部索引略有区别）：

\[
M_{j\to i}(x_i)=K_{j\to i}(x_i)\oplus x_i\Delta_j.
\]

Delta 是相应节点的私有认证相关量，复用引擎不会公开 Delta。每轮的比特、MAC/key
材料仍重新生成。认证 AND 三元组的逻辑关系为：

\[
[a], [b], [c],\qquad c=a\land b,
\]

方括号表示带认证信息的分布式份额。这些随机三元组、掩码、wire labels 和混淆表
都是本轮消耗品；本原型不能保存一份再供多次用户认证使用。

## 5. 计时口径及复现实验

```bash
# 先构建对应参与者数量的原生程序
cmake --build build --target tls_smpc_native_3 -j 2

# 系统初始化与预处理分离
python3 -m sms_auth.prototype_benchmark --parties 3 --tls-mode established \
  --runtime-mode persistent --warmup 1 --rounds 3 \
  --output-dir /tmp/sms-runtime-persistent
python3 -m sms_auth.analyze_prototype --directory /tmp/sms-runtime-persistent

# 同一版本逐任务重新初始化的对照；不要与上一个实验同时运行
python3 -m sms_auth.prototype_benchmark --parties 3 --tls-mode established \
  --runtime-mode fresh --warmup 1 --rounds 3 \
  --output-dir /tmp/sms-runtime-fresh
python3 -m sms_auth.analyze_prototype --directory /tmp/sms-runtime-fresh
```

`summary.json` 分别记录 `system_init_seconds`、`tls_setup_seconds`、注册及认证的
`offline_seconds/online_seconds`。部署、证书生成、编译缓存和服务启动另见
`deployment/setup.json`；它们并未因本次改动从旧预处理数字中再次扣除。

每个原生任务保留以下细分数据（子项嵌套，不能全部相加）：

| 指标 | 范围 |
| --- | --- |
| `public_plan_seconds` | 公共图构建/查询及计划验证 |
| `emp.setup.seconds` | 本轮 CMPC 构造与阶段同步 |
| `emp.setup_ot.seconds` | setup 内 Fpre 引擎初始化；persistent 任务为 0 |
| `emp.setup_buffers.seconds` | setup 内本轮数组分配 |
| `emp.preprocess_independent.seconds` | 整个输入无关预处理及阶段同步 |
| `emp.independent_triples.seconds` | 上一项内的认证三元组生成，包含其中的检查 |
| `emp.independent_bits.seconds` | 上一项内的额外认证比特生成 |
| `emp.independent_check.seconds` | 上一项内的额外认证比特检查 |
| `emp.preprocess_dependent.seconds` | 电路相关材料生成及阶段同步 |
| `emp.online.seconds` | 原生在线计算及阶段同步 |
| `idle_seconds` | READY 到提交在线输入之间的等待 |

`emp.transport.seconds` 含任务计算和 READY 后等待，与其他阶段重叠，不能当作纯网络
握手开销相加。细分子计时及 init_transport/init_threads 的 `sent_bytes=0` 表示未单独
采样流量；只有带通信计数器的主阶段具有对应字节计量。

初始化的 `init_transport/init_threads/init_base_ot` 在运行时目录的
`initialized.json` 中记录，并汇总到 `node-events.json`。每轮细分数据在
`analysis.json` 的 `authentication_component_means` 中以 `prepared.*` 前缀汇总。

完整成本仍应按：

\[
T_{\mathrm{total}}=T_{\mathrm{deployment}}+T_{\mathrm{system\ init}}+
T_{\mathrm{TLS\ init}}+\sum_r(T_{\mathrm{pre},r}+T_{\mathrm{online},r})+
T_{\mathrm{idle}}+T_{\mathrm{teardown}}.
\]

客户端墙钟是端到端指标；参考节点的阶段时间用于定位瓶颈，不把 N 个并行节点耗时
相加。若以后批量预填充材料池，其生成/补充成本必须按消耗轮数分摊，不能消失在
“系统初始化”里。三轮结果用于功能和性能诊断，小幅收益需要更多交替对照样本确认。
