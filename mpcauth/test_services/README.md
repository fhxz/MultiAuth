# 本地 HTTPS 短信测试网关

这是独立进程运行的短信服务商模拟器。当前支持 HTTPS 接收、测试 API 凭据认证、
SQLite 持久化模拟收件箱和幂等重试。依赖 Python 3 标准库及生成证书时使用的
系统 OpenSSL，不需要安装 Python 第三方包或编译现有 C++ 项目。

本模块不发送真实短信，不实现手机号所有权认证，也不启动 TLS-in-SMPC。
测试客户端使用普通 HTTPS，网关作为外部服务商角色会看到完整手机号和短信。
N 个认证节点共同连接该网关时，它仍是一个外部进程，不计入参与方数量。
已接入的完整模拟认证演示见 [sms_auth](../sms_auth/README.md)。

## 一键验证

在项目根目录运行：

```bash
bash scripts/local_sms_gateway_demo.sh
# 等价：python3 -m test_services.demo
```

演示在临时目录生成独立证书和测试 API key，启动网关子进程（使用操作系统分配的
空闲回环端口），通过 HTTPS 提交一条合成短信并重试，检查收件箱只有一条记录。
首次请求固定使用 TLS 1.2 / ECDHE-RSA-AES128-GCM-SHA256；后一次允许协商 TLS 1.3。
完成或中断时停止本次子进程并清理本次临时目录，不操作已有网关。
输出“演示通过”只表示网关联调通过，不是用户认证通过。

## 手动运行并保留收件箱

1. 生成独立测试证书和 API key，输出目录必须不存在：

```bash
python3 -m test_services.certificates
```

默认路径为 `test_services/runtime/certs/`：

| 文件 | 用途 |
| --- | --- |
| ca.pem | 网关测试 CA 公钥证书，发给测试客户端和未来各认证节点 |
| server.pem / server.key | 仅网关部署的服务器证书及私钥 |
| api-key.txt | 随机生成的模拟发送 API 凭据，内容不打印到终端 |
| ca.key | 仅签发测试证书的私钥，不分发给认证节点 |
| gateway.json | 公开的路径和证书名称说明 |

证书有效期两天，DNS SAN 默认 `sms-gateway.example.test`。连接 IP 与身份名称分开，
无须配置 DNS 或修改 hosts 文件。不会覆盖既有目录，过期后可选择新目录：

```bash
python3 -m test_services.certificates --output-dir /tmp/sms-certs-new \
  --server-name sms-gateway.example.test
```

2. 在一个终端启动网关：

```bash
python3 -m test_services.sms_gateway serve
```

默认监听 `127.0.0.1:34443`，状态保存在 `test_services/runtime/sms-gateway/`。
TLS 握手默认等待 5 秒。多方 MPC 实验可显式传入 `--handshake-timeout 210`
（允许 0～3600 秒，不含 0），以容纳联合 ECDHE。HTTP 请求/关闭等待默认 5 秒；
完整联合 TLS 实验可增加 `--request-timeout 600`，给 Finished 后的 MPC 留出时间。
此选项同样要求有限正数且不超过 3600 秒。
启动输出一行包含实际地址的 JSON；端口被占用时退出，不终止占用者。
Ctrl+C 停止，重新执行保留此前收件箱和请求编号。

可配置全部路径、地址与端口：

实验时可选 `--metrics-dir <目录>`，记录公开请求编号及收到完整 body 后的解析、
存储耗时。不记录手机号、API key 或短信内容；该时间不含 TLS/网络等待。

```bash
python3 -m test_services.sms_gateway serve \
  --host 127.0.0.1 --port 34443 \
  --cert-file test_services/runtime/certs/server.pem \
  --key-file test_services/runtime/certs/server.key \
  --api-key-file test_services/runtime/certs/api-key.txt \
  --state-dir test_services/runtime/sms-gateway
```

`--port 0` 可选择空闲端口。此实现支持 IPv4，跨机器实验可绑定 `0.0.0.0`，客户端
须指定可达 IP。相对 CLI 路径按当前工作目录解释；默认路径由模块所在目录定位。

3. 另一个终端发送示例短信：

```bash
python3 -m test_services.sms_gateway send \
  --request-file test_services/examples/sms-request.json --tls12
```

测试客户端可指定 `--host`、`--port`、`--server-name`、`--ca-file`、`--api-key-file`。
默认验证 CA 和 DNS SAN，没有跳过验证选项。`--tls12` 仅用于显式验证预留的 TLS 1.2
密码套件；不指定时可协商 TLS 1.2 或 TLS 1.3。退出码 0 表示网关接收/幂等确认，
2 表示请求/配置/连接失败；不是认证判定。

4. 以收件人模拟器/测试操作者角色在本机读取收件箱：

```bash
python3 -m test_services.sms_gateway inbox --request-id sms-demo-001
```

可用 `--state-dir` 选择目录，`--limit` 限制条数（默认 100，最大 1000）。该命令只读
SQLite 文件，不通过网络，也不会因路径写错自动创建空收件箱。没有 HTTP inbox
接口，发送 API key 不授予短信明文读取权限。认证节点不应部署/读取网关状态目录。

## 发送协议 v1

为支持在 MPC 内验证完整响应，可选头 `X-MPCAuth-Receipt: v1` 启用确定性实验回执。
该 profile 要求 64 位小写十六进制 request_id；首次存储返回 `receipt.py` 定义的完整
HTTP 201 回执，重复请求返回 409。未指定此头时继续使用下面的原始 JSON/幂等接口。
这是模拟服务商适配接口，不代表任意真实短信供应商的响应格式。

`python3 -m test_services.sms_recipient --state-dir <dir> --request-id <id> --output-file <new-file>`
可作为独立收件人模拟器，把指定短信中的 64 位十六进制挑战写入新建的 0600 文件，
终端仅输出公开接收状态。该工具和网关收件箱不得部署到认证节点。

```http
POST /v1/sms/send HTTP/1.1
Host: sms-gateway.example.test:34443
Authorization: Bearer <模拟 API key>
Content-Type: application/json
Content-Length: <UTF-8 请求体字节数>
```

```json
{
  "request_id": "sms-demo-001",
  "phone_number": "+12025550123",
  "message": "MPCAuth local test challenge: 0123456789abcdef0123456789abcdef"
}
```

严格要求这三个字段，不接受额外字段或重复 JSON 键。

| 字段 | 限制 |
| --- | --- |
| request_id | 1–96 位 ASCII 标识符：首位字母/数字，其余允许字母/数字/下划线/点/短横线 |
| phone_number | `+` 加 7–15 位数字，首位非 0；仅格式检查，不验证号码归属或实际存在 |
| message | 1–1600 个 Unicode 字符，非全空白；拒绝孤立代理码及除换行/回车/Tab 外的 C0 控制符 |

请求体最多 16384 字节；只接受有单一 Content-Length 的 JSON 请求，不支持 chunked
传输。认证信息、短信内容和号码不写入服务日志。收件箱明文是有意保留的模拟投递
结果，SQLite 文件和新生成私钥/API key 使用 0600，新建状态/证书目录使用 0700。
短信字符上限是测试约定，不模拟运营商分段、计费、收件延迟或送达回执。

首次接收返回 HTTP 201：

```json
{
  "service": "mock-sms-gateway",
  "status": "stored",
  "request_id": "sms-demo-001",
  "message_id": "sms_<随机消息编号>",
  "duplicate": false
}
```

相同请求编号与相同手机号/内容重试时，返回 HTTP 200、同一 message_id 及
`duplicate: true`，不新增消息。请求编号相同但内容或手机号不同返回 409。
编号在整个测试网关内唯一，服务重启后继续有效。SQLite 写事务保证并发重试也只
产生一条消息。API key 本身不写入数据库。

| HTTP 状态 | 含义 |
| --- | --- |
| 200 / 201 | 幂等确认 / 首次保存，仅表示模拟网关接收 |
| 400 | 非法 JSON、字段、号码、短信或 HTTP 消息长度格式 |
| 401 | 缺失、重复或错误的 Authorization |
| 404 | 不存在的路径，包括所有 HTTP 收件箱查询 |
| 408 | 请求体读取超时 |
| 409 | request_id 对应的内容冲突 |
| 413 | 请求体为空或超过上限 |
| 415 | 非 JSON Content-Type |
| 503 | 存储暂不可用 |

`GET /health` 返回不含秘密的服务状态，无须 API key。所有连接均经 TLS；普通 HTTP
不会获得发送服务。TLS 证书错误在握手阶段失败，不返回上述业务 HTTP 状态。

## 与 tls_smpc 对接

保持现有节点配置独立，本步骤不修改或生成 `tls_smpc` 的参与方证书。
未来各节点的 `gateway_ca_file` 应指向本模块生成的 `ca.pem` 副本；不要复制 ca.key
或 server.key。TLS 目标与公共接口示例一致：

```python
from tls_smpc import Target

target = Target(
    host="127.0.0.1", port=34443,
    server_name="sms-gateway.example.test",
    connection_mode="direct_tls",
    tls_profile="tls12-ecdhe-rsa-aes128-gcm-sha256-v1",
)
```

本地普通 HTTPS 客户端读取完整测试 API key 仅用于网关自身验证。未来 SMS 认证
节点应保存自己的 API key、手机号和挑战份额，并由真实 TLS-in-SMPC 后端生成
HTTPS 请求。此处示例 `send` 不能代替该后端。网关的 `stored` 结果也不能代替
用户对挑战的证明。后续新增 Email 时再实现独立 SMTP 模拟服务。

## 验证

```bash
python3 -m unittest discover -s test_services/tests -v
```

测试使用临时目录和操作系统分配的本机端口，真实启动 HTTPS 网关子进程，覆盖
正常提交、本机读取、认证失败、非法输入、幂等与冲突、并发重试、进程重启、
CA/主机名验证失败，以及 TLS 1.2 互操作。需要允许本地 TCP 监听。
