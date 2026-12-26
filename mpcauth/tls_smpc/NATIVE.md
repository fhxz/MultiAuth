# N 方原生运行底座

这一阶段提供真实 EMP 多方计算的运行链路：每节点私有 stdin 输入、节点间 mTLS、
公共任务绑定、阶段屏障、超时/取消、进程清理和本地一次性会话记录。
`NativeBackend` 实现独立的 `describe()` / `run_smoke()` 诊断入口。
**它尚不能与 HTTPS/SMTP 网关建立联合 TLS 会话。**
后续已在相同运行底座上增加 HMAC-SHA256 / TLS 1.2 PRF 的真实 MPC 份额计算，
使用独立的 `NativeCryptoBackend.compute()` 入口，见 [CRYPTO.md](CRYPTO.md)。

## 编译与一键运行

在项目根目录执行；依赖当前仓库的 EMP/jsoncpp、CMake、C++ 工具链、OpenSSL 开发库、
Python 3。生成演示证书还需 `openssl` 命令。

```bash
cmake -S . -B build -DTLS_SMPC_PARTIES='2;3;4'
cmake --build build --target tls_smpc_native_2 tls_smpc_native_3 tls_smpc_native_4 -j2

python3 -m tls_smpc.native_backend describe --parties 3
bash scripts/local_tls_smpc_native_demo.sh --parties 3
bash scripts/local_tls_smpc_native_demo.sh --parties 4 --case different
```

构建目标为 `tls_smpc_native_N`，默认路径 `build/bin/tls_smpc_native_N`。
人数在编译时固定；配置 N 与二进制 N 不符会在启动网络前拒绝。CMake 可指定其他
N>=2，例如 `'2;3;4;5'`，但本阶段实际验证范围是 2、3、4 方；更多节点仍需单独
构建、端口容量检查和运行测试。各命令可用 `--binary` 指定其他构建目录的程序。

演示自动生成短期测试 CA、每节点独立证书和合成 XOR 份额，启动 N 个原生子进程。
每节点持有两个 16 字节份额，分别对应秘密值 X 和 Y。电路在 MPC 内计算
`X == Y`，只公开一个布尔值；不会在某个节点先重构完整 X/Y。
每方输入通过 EMP 的私有输入协议导入。输出示例：

```json
{
  "status": "completed",
  "party_count": 3,
  "diagnostic_equal": true,
  "tls_session_available": false
}
```

实际演示输出还包含每节点的 `results`。`different` 案例输出 `false`，退出码仍为 0，
因为计算正常完成。它不是认证判定，没有 `accepted` 字段。错误退出码为 2，Ctrl-C
为 130。默认临时文件会被清理；要保留诊断，指定尚不存在的目录：

```bash
bash scripts/local_tls_smpc_native_demo.sh --parties 3 \
  --base-port 35000 --timeout 30 --output-dir /tmp/tls-native-run
```

测试部署工具掌握全部合成输入及测试私钥，仅用于本机联调。真实节点部署时，每个
参与者只能取得自己的私钥、份额和配置。测试证书有效期为两天。

## 分节点运行

先生成一次公共会话及各节点独立目录，不启动计算：

```bash
python3 -m tls_smpc.native_demo --parties 3 --prepare-only \
  --timeout 120 --output-dir /tmp/tls-native-manual
```

在三个终端中分别执行下列命令，将 `node-1` 替换为 `node-2`、`node-3`：

```bash
python3 -m tls_smpc.native_backend smoke \
  --config /tmp/tls-native-manual/cluster.json \
  --session-file /tmp/tls-native-manual/session.json \
  --transport-file /tmp/tls-native-manual/emp-ports.json \
  --node-config /tmp/tls-native-manual/node-1/node.json \
  --input-file /tmp/tls-native-manual/node-1/input.json
```

所有节点必须在超时内启动，并使用完全一致的公共 cluster/session/transport 文件。
命令行只传文件路径；桥接读取本节点输入后通过子进程 stdin 传递，秘密份额不进入
子进程参数、环境变量、任务摘要或状态 JSON。`input.json` 是**测试输入文件**，包含
`left_share` / `right_share` 两个 32 位十六进制字符串；应用可直接调用
`NativeBackend.run_smoke(request, local, transport, left_share, right_share)` 传递内存字节。

跨主机运行可调用 `native_demo.prepare(root, cluster, transport)` 为实际 IPv4 拓扑
准备测试部署，或者自行配置 PKI 和各节点输入。配置应在本地经授权后加载；摘要
只能保证一致，不能授权一个外部提交的任务。每台主机只分发三个公共 JSON、本节点
目录与匹配 N 的二进制，不能分发整个演示目录或 `issuer/ca.key`。
`node.json` 的相对路径以它自身所在目录解析；必要时调整 `listen_host`。
`run_local()` 只接受回环地址，不提供远程进程启动。跨主机部署尚未纳入本阶段测试。

## 显式 EMP 多端口配置

公共 `tls-smpc-cluster/v1` 的 `control_port` 和 `mpc_port` 仍保留原来的单端口语义。
原生诊断不监听这两个端口，额外使用 `tls-smpc-emp-port-map/v1`：

```bash
python3 -m tls_smpc.native_backend plan-ports \
  --config tls_smpc/config/local.json --base-port 35000 \
  --output /tmp/emp-ports.json
```

输出文件必须不存在。文件保存 `schema`、`cluster_digest` 和按节点顺序排列的
`bases: [{participant_id, base_port}, ...]`。终端还输出完整 `channels`，可用于配置
防火墙。基础端口不是单个监听端口。对于节点索引 `i < j`、组 `g=0,1`、通道 `c=0,1`：

```text
i 连接 j.host : (base[j] + 2*g*(N*N+1) + 2*(i*N+j) + c)
```

共有 `2*N*(N-1)` 个通道；每个通道都通过 mTLS 校验对方 CA 和指定 DNS SAN，拒绝
通配符/CN 回退，并绑定 job、节点对、组和通道。所有节点使用同一份映射。Python 与
原生程序都检查推导端口溢出、通道重叠及与公共预留端口冲突。配置校验不能保证端口
未被其他进程占用，通配监听/NAT 情况也需部署者处理；连接失败会中止或在超时后退出。

## 生命周期与故障处理

`job_id` 绑定完整公共会话（目标、任务、nonce、拓扑、超时等）、传输映射和电路摘要。
各节点先建立全部认证通道并完成 ready 屏障，再运行 EMP 预处理和在线计算，完成
结果一致性屏障后退出。Python 只接受退出码 0 且完整绑定一致的单条原生结果。

本节点 `state_dir` 下记录：

```text
native.lock                          节点排他运行锁
native-identity.json                 该目录所属节点
native-smoke/<session_id>/
  started.json                      公开任务与 job_id
  native.stderr                     原生诊断日志
  result.json                       completed / aborted 及诊断结果
```

同一节点状态目录只允许一个原生任务。会话目录以排他方式创建，重复使用同一
`session_id` 会拒绝，失败任务也不能重试原 nonce。重新运行应向全体节点分发含新随机
nonce 的公共会话，保留历史状态。调用 `cancel()` 会终止子进程组并回收进程；之后
需创建新的 `NativeBackend` 实例。原生 alarm 与 Python 超时双重限制等待。

Python 正常处理故障时写入 `aborted`，诊断值为 null；整个宿主进程被强制终止可能只
留下 `started.json`，该会话仍被视为已消费。原生子进程有自身的截止时间。记录不具备
抵抗管理员删除、状态目录回滚或跨状态目录重放的能力，不是全局事务日志。网络中断
可能让部分节点先完成、其他节点中止；未来认证业务必须单独实现最终状态协调。

## 验证与下一步

```bash
# 默认只做离线契约及已构建二进制的输入边界检查；网络测试跳过
python3 -m unittest discover -s tls_smpc/tests -v

# 需要已构建 2/3/4 方程序，且允许本机 TCP 监听/连接
env TLS_SMPC_NATIVE_INTEGRATION=1 python3 -m unittest discover -s tls_smpc/tests -v
```

集成测试覆盖 N=2/3/4 的 true/false、错误证书/CA、目标绑定不一致、缺席超时及恢复、
重复会话、并发锁、主动取消、逐节点 CLI 和一键演示。没有宣称覆盖全部恶意 MPC
消息篡改场景或完成密码学审计。

参与方 mTLS 的密钥是各节点独立持有的传输密钥；尚不存在秘密共享的**外部网关 TLS
会话密钥**。`gateway_ca_file` 和 TLS profile 当前只是公共接口预留字段，诊断不读取
网关 CA、不联系测试网关。`NativeBackend.capabilities()` / `open_session()` 仍显式
报不可用。下一步将已有 HMAC/PRF 份额运算整合进联合 TLS 握手，并补齐密钥交换和记录处理，然后才接通
HTTPS 网关及 SMS 业务；Email 后续增加 SMTP/STARTTLS 适配。
