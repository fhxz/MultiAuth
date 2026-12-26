# Email 认证实验：第一步（配置与接口）

本模块采用有限进程实验的组织方式。**当前仅实现配置、数据结构、接口定义和只读检查
入口；尚不能发送邮件或完成注册、认证。**没有新增节点 HTTP 服务、数据库或邮件队列。
现有 SMS、其他认证模块与公共 TLS 后端的执行行为未修改。

## 检查入口

在项目根目录执行，均无需编译、生成证书、启动 SMTP 或 MPC 进程：

```bash
# 查看当前真正实现的能力
python3 -m email_auth describe

# 验证公开部署配置；另外提供 parties-2 和 parties-4
python3 -m email_auth inspect --config email_auth/config/parties-3/deployment.json

# 验证单个节点的配置及路径绑定
python3 -m email_auth inspect-node --config email_auth/config/parties-3/node-1.json

# 向 stdout 输出指定 N 的公开示例；不创建文件或生成秘密
python3 -m email_auth example --parties 4

python3 -m unittest discover -s email_auth/tests -v
```

成功检查返回 `status: configuration_valid`，同时明确返回：

```json
{
  "credentials_checked": false,
  "network_checked": false,
  "capabilities": {
    "implementation_stage": 1,
    "configuration_available": true,
    "authentication_available": false,
    "runnable_party_counts": []
  }
}
```

以上为输出节选。配置错误返回非零退出码。配置有效不代表证书有效、端口空闲、
SMTP 可达或 STARTTLS 已经实现；检查命令不会宣称预处理 READY 或认证成功。

## 文件与配置

| 文件 | 职责 |
| --- | --- |
| `config.py` | `MailProfile`、`Deployment`、`NodeBundle` 及公开示例生成 |
| `contracts.py` | 初始化请求、认证轮次、节点邮箱份额、用户响应 |
| `api.py` | 后续 worker 使用的后端接口和明确不可用的占位实现 |
| `__main__.py` | 只读配置检查命令 |
| `config/parties-{2,3,4}/` | 对应 N 的部署及所有节点配置；不含证书、密钥或收件人份额 |

公开部署使用 `email-auth-deployment/v1`，包含：

- `deployment_id`：部署标识，64 位小写十六进制。
- `cluster`：复用 `tls-smpc-cluster/v1` 的 N-of-N 配置；N 取参与者列表长度，不重复维护
  另一个可能矛盾的 `party_count`。
- `target`：公开 SMTP 网关，要求 `smtp_starttls` 和当前 MFL512 TLS 1.2 配置标识。
- `mail`：固定邮件模板、公开地址长度、发件地址、EHLO 名称及挑战/响应编码。
- `emp_transport`：复用公共 EMP 端口映射，并校验集群身份和已知端点冲突。
- `timeout_seconds`：有限正数，最大 3600 秒。

公开配置严格拒绝额外字段，包括收件邮箱、全部邮箱份额或 SMTP 密码。配置摘要绑定
全部公开参数；改变参与者、网关、模板、端口或超时会改变绑定。检查不做 DNS 解析，
不推断不同主机名是否指向同一地址；后续运行时分配的任务槽端口须在实际分配时再验证。

配置格式接受 2..16 方，与现有 MASCOT 上限一致；提供并验证了 2/3/4 方示例。
此范围不是 Email 可执行能力声明。当前 Email 没有任何可运行的后端；后续仍需选择
对应 N 的原生二进制，现有项目主要构建 2/3/4 方版本。

每个节点的 `node-i.json` 只引用自己的 `node-i.tls.json`。本地证书、私钥和状态目录
沿用 `tls-smpc-node/v1`。`mascot_transport_file`、`mascot_credentials_dir` 是后续
握手步骤需要的路径预留，第一步不读取它们、不创建假证书或假证书指纹。

所有相对路径以**引用它的配置文件所在目录**为基准。移动整套配置目录后，部署摘要
不变，相对路径重新解析；绝对路径仍需使用者自行维护。示例采用不同节点目录保存
各自未来的私钥与状态，不需要复制另一个节点的秘密。

## 固定邮件与输入编码

`email-auth-text/v1` 的邮件形状如下（每行使用 CRLF）：

```text
From: <公开 sender_address>
To: <秘密收件地址，恰好 address_bytes 字节>
Subject: MPCAuth verification

MPCAuth code: <32 字节挑战的 64 字符小写十六进制编码>
```

最后保留 CRLF；SMTP DATA 另追加 `.\r\n` 终止行。模板中尖括号是此文档的占位符，
不是实际邮件头的一部分。固定正文不会产生以点开头的数据行；后续若扩展正文必须
重新处理 SMTP 点转义与长度计划。

默认 `address_bytes=18`，如实验邮箱 `alice@example.test`。地址使用受约束 ASCII：
local-part 允许字母、数字、`_+.-`，最长 64 字节，不允许首尾点或连续点；域名为
小写 ASCII DNS 名称且至少包含一个点。禁止 CR/LF、NUL、空格、引号式地址和国际化
邮箱。本配置不是完整 RFC 邮箱解析器。

地址**内容秘密、长度公开**。不在 RCPT 地址里添加空格/NUL 来凑长度；实际地址长度
必须与实验配置一致。`MailProfile.validate_address()` 仅用于客户端明文输入检查，
不能拿随机 XOR 份额做邮箱语法检查。恶意节点的输入合法性检查属于后续 MPC 实现。

默认长度计划：MAIL FROM 41 字节，RCPT TO 30 字节，DATA 命令 6 字节，邮件本体
172 字节，包含 DATA 终止行共 175 字节。这些是**计划值而非实测网络量**，不包含
SMTP 回复、协商、TLS 头或认证标签，也不是论文的 165 字节负载复现。

挑战和响应都固定为 32 字节。响应契约采用已有 HMAC-SHA256 实例化 PRF：

```text
C   = C_1 XOR ... XOR C_N
R_i = HMAC-SHA256(key=C, message=uint32_be(i))     # i 为 1..N
```

本步仅约定上述编码，没有生成 C、计算 HMAC 或执行 MPC。后续将复用批量 HMAC 的
定向输出；每个节点只收到自己的预期 R_i。会话、轮次和参与者绑定在外层任务描述符中，
每轮新鲜挑战和一次性消费由后端实现。不能直接拿 SMS 硬编码上下文的响应函数替代此契约。

## 数据结构与生命周期接口

| 类型 | 内容与约束 |
| --- | --- |
| `InitializationRequest` | 部署摘要、实验 epoch；初始化与连接生成不同的公共会话标识 |
| `EmailRound` | 部署摘要、用户名、注册标识、轮次 nonce、registration/authentication 用途 |
| `LocalProfile` | 本节点身份和一个 `LocalShare("email-address", ...)`；默认 pending_registration |
| `ClientResponse` | Email 轮次、目标节点、仅该节点的 32 字节响应 |

`EmailRound.session(deployment, phase)` 产生现有公共 `SessionRequest`。challenge、format、
smtp、verify 各阶段的标识不同；身份、用途、注册标识或 nonce 变化也会改变标识。
没有随机数生成器或持久化防重放存储藏在这些数据类中，后续调用方须提供新鲜 nonce，
后端须实现实际一次性消费。

`LocalProfile.validate_for()` 检查部署、节点身份和份额长度；`validate_round()` 还检查
用户名、注册标识及状态。随机份额不要求能解码为 ASCII。`public_summary()` 只输出
身份、状态及份额槽位/长度/编码，不输出份额内容或其哈希。`repr` 隐藏地址份额和响应。
私有输入应经本节点私有通道传递；不要使用 `dataclasses.asdict()` 将私有对象写入公开日志。
本步没有实现用户份额分发、自动从 pending 转为 registered 或邮箱所有权证明。

`EmailBackend` 定义后续实现的接口：

| 方法 | 后续职责 |
| --- | --- |
| `initialize(request)` | 初始化本节点运行时，不生成本轮挑战 |
| `connect(request)` | 建立联合 STARTTLS/SMTP 会话 |
| `prepare(round_)` | 准备本轮一次性计算材料 |
| `begin(round_, enrollment=None)` | 在线生成挑战并投递邮件；注册时提交本节点待确认资料 |
| `verify(response)` | 消费本轮响应、确认全体结果，成功后才确认注册 |
| `close()` | 清理资源，不产生认证结论 |

`UnavailableEmailBackend` 的前五个方法一律抛出 `BackendUnavailableError`，`close()`
为空清理操作。它不会连接外部服务器，不返回模拟成功结果。当前公共 TLS 后端对
`smtp_starttls` 的执行限制没有被放宽。

## 后续步骤

1. **已完成：** 配置、数据结构、接口、只读检查及 2/3/4 方示例。
2. 新增独立 SMTP/STARTTLS 实验接收端和模拟收件人。
3. 为公共 TLS-in-SMPC 实现同一 TCP 连接上的 STARTTLS 升级。
4. 实现秘密地址/挑战编码、SMTP 事务及回复检查。
5. 串联用户注册和认证，验证错误响应及重放拒绝。
6. 接入公共运行时与真实离线预处理；按记录数量规划任务槽位。
7. 分开测量初始化、会话建立、注册/认证预处理和完整在线过程。
