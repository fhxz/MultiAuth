# 双哈希秘密共享认证：网络 MPC 闭环

用户分别计算 SHA256(q)、SHA256(a)，分别进行 N 方 XOR 秘密共享。注册时服务器
保存各自的基准份额；认证时用户生成新随机份额，N 个服务器经网络 MPC 联合比较。
Python、worker、协调节点都不汇总全部份额，也不重建完整哈希。

## IP 和端口配置位置

| 部署方式 | 用户源地址 | 服务器列表 |
| --- | --- | --- |
| 本机（默认） | `paper_auth/config/client.json` | `paper_auth/config/local.json` |
| 多台机器 | `paper_auth/config/client.distributed.example.json` | `paper_auth/config/distributed.example.json` |

用户配置的 `host` 是用户实际拥有的 IPv4，`port` 是主动连接时绑定的固定源端口。
用户无需监听回调端口，结果沿原 TLS 连接返回。不要并发运行使用同一源端点连接
同一服务器的客户端命令。经过 NAT 后，服务器看到的地址可能不同。

服务器配置中，每个 `servers[]` 条目的含义：

| 字段 | 用途 |
| --- | --- |
| `server_id`、`server_index` | 唯一节点名、从 1 开始连续排列的参与方编号 |
| `host` | 用户及其他节点连接的目标 IP，必须可达 |
| `listen_host` | 本机绑定 IP，可以填本机网卡 IP 或 `0.0.0.0` |
| `port` | 用户注册/认证请求端口 |
| `peer_control_port` | 节点间 mTLS + JSON 控制端口 |
| `mpc_base_port` | MPC 端口计算基数，不是唯一监听端口 |
| `tls_server_name` | 本节点证书 SAN 的独立 DNS 身份；按 IP 连接，不需要 DNS 解析 |

每对节点 i<j 由 i 连接 j。两个通道组 g=0,1、每组两个通道 c=0,1；j 监听：
`base[j] + 2*g*(N*N+1) + 2*(i*N+j) + c`。
默认三方、base=27000：

| 节点 | 用户端口（本地/分布式） | 控制端口（本地/分布式） | MPC 监听端口 |
| --- | --- | --- | --- |
| server-001 | 25000 / 25000 | 25200 / 25200 | 无，仅主动连接 |
| server-002 | 25001 / 25000 | 25201 / 25200 | 27010、27011、27030、27031 |
| server-003 | 25002 / 25000 | 25202 / 25200 | 27012、27013、27018、27019、27032、27033、27038、27039 |

同机监听端口不能冲突，不同机器可以使用同样端口。防火墙需允许用户访问请求
端口，以及服务器互访控制端口和上述 MPC 端口。查看实际配置及完整端口列表：

```bash
python3 -m paper_auth.client show-network
python3 -m paper_auth.client show-network \
  --config paper_auth/config/distributed.example.json \
  --client-config paper_auth/config/client.distributed.example.json
```

编辑示例文件不会自动启用它；运行时必须传入相应的 `--config`、`--client-config`。

## 构建和手动运行

以下命令均在项目根目录执行。依赖现有项目的 CMake、C++ 编译器、OpenSSL 开发库
及 Python 3；Python 部分无新增第三方依赖。

```bash
cmake -S . -B build -DPAPER_AUTH_PARTIES=3
cmake --build build --target paper_auth_mpc_3 -j2
bash scripts/generate_paper_auth_test_certs.sh paper_auth/runtime/certs 3
python3 -m paper_auth.client create-random-credential
```

证书命令要求目标目录不存在或为空，不会覆盖已有证书。生成不同节点身份的
**测试证书**，SAN 为 `server-001.example.test` 等，有效期两天。旧 localhost
证书不适用于新配置；请使用新的空目录生成，并通过参数指定路径，或自行更新证书。
正式部署使用受控 CA，节点证书应允许 TLS 服务器和客户端用途。各服务器只能
部署自己的私钥和证书、CA 公钥证书，不部署 CA 私钥或其他节点私钥。

三个终端分别启动：

```bash
python3 -m paper_auth.server --server-id server-001
python3 -m paper_auth.server --server-id server-002
python3 -m paper_auth.server --server-id server-003
```

全部出现对应的 `服务器 IP:端口` 后，第四个终端执行：

```bash
python3 -m paper_auth.client enroll --username alice --credential-id credential_1
python3 -m paper_auth.client authenticate --username alice --credential-id credential_1
```

终端显示 `认证结果：通过`（退出码 0）、`不通过`（比较完成但不匹配，退出码 1）
或 `中止`（未获得有效结果，退出码 2）。客户端要求所有节点的任务标识及结果
一致，不采用多数票。网络消息和结果文件仍保留结构化字段，只有终端展示改变。

注册、认证只打印阶段开始/结束时间、耗时、用户与服务器 IP:端口、双哈希份额
和认证结果，不再打印整段 JSON。开始/结束时间带毫秒和本机时区，耗时使用
单调时钟计算，以毫秒显示并保留三位小数；客户端耗时包括读取配置/凭据、哈希分片、网络交互、MPC 等该阶段
处理，不包含启动前的构建和证书生成。服务器显示本节点处理时间，不与其他机器
的时钟相减。各服务器终端只显示自己接收的份额，客户端展示本次分发且获得响应
的份额；认证份额标记为“认证候选”，不代表覆盖注册基准。

注意：这些十六进制份额是秘密材料，汇集全部服务器的日志可以重建哈希。
按当前实验要求直接打印，请勿将此输出用于生产或上传公开日志。
`show-network` 作为显式诊断命令仍输出 JSON；一键演示只在准备失败时展示准备日志。

注册成功后用户保存 `<credential-file>.registration.json` 回执，包含统一
`enrollment_id` 和公开拓扑；认证时读取回执。一个默认回执对应一组用户、凭据
ID 和集群。多账户用不同 `--receipt-file`；测试错误凭据时，可以指定另一个
`--credential-file`，并用 `--receipt-file` 指向原注册回执。

服务器可用 `--state-dir`、`--cert-file`、`--key-file`、`--ca-file` 和
`--mpc-binary` 覆盖路径。默认 MPC 程序为 `build/bin/paper_auth_mpc_<N>`，
CA 默认是节点证书旁的 `ca.pem`。启动时检查二进制参与方数量与集群一致。
默认准备超时 30 秒、MPC 执行超时 120 秒，可以用 `--ready-timeout`、
`--mpc-timeout` 修改。客户端默认 `--timeout 180`，应留足准备、执行和网络时间。

## 用户和三台服务器分别部署在四台机器

修改两份 distributed 配置：用户 host 填用户自己的 IP；服务器列表的三个 host
分别填三台服务器的 IP。把相同服务器列表分发到四台机器。在每台服务器构建
相同版本的三方程序，部署各自证书和状态目录，并开放前述端口。

每台服务器分别运行对应 ID 的命令：

```bash
python3 -m paper_auth.server \
  --config paper_auth/config/distributed.example.json --server-id server-001
# 另两台分别使用 server-002 和 server-003
```

用户机器运行：

```bash
python3 -m paper_auth.client enroll \
  --config paper_auth/config/distributed.example.json \
  --client-config paper_auth/config/client.distributed.example.json \
  --username alice --credential-id credential_1
python3 -m paper_auth.client authenticate \
  --config paper_auth/config/distributed.example.json \
  --client-config paper_auth/config/client.distributed.example.json \
  --username alice --credential-id credential_1
```

不要把远端机器写成 127.0.0.1；listen_host 可以是 0.0.0.0，host 不可以。
TLS 身份名称与 IP 分开配置：只改变 IP 不要求改变证书 SAN 名称。

## 注册、调度和比较原理

注册时客户端生成所有节点共用的 enrollment_id，节点保存自己的 Q_i、A_i，
并生成本地 registration_id。全部节点成功后客户端才写回执。跨节点注册不是
原子事务：部分成功时，应重新完整注册；不同批次不能参与同一次比较。

认证时客户端以新随机分片和新 round_id 并行请求全部节点。每个节点保存候选
Q'_i、A'_i，锁定当前基准。server-001 通过 mTLS 查询所有参与方是否 ready；
任务摘要绑定用户、凭据、注册批次、轮次、公开拓扑、协议和电路摘要。全部准备
完成，协调节点进入 running，其他节点确认后各自启动本地 C++ 子进程。

Python 只通过 stdin 传入本节点四份分片，不放在命令行参数里。C++ 进程之间
经 mTLS 完成预处理和在线计算；连接同时绑定节点对、通道编号和任务摘要。
每台服务器的四份共享作为它的私有输入交给 AG-MPC，不直接复用旧演示程序的
外部认证份额格式。MAC、密钥及预处理材料由服务器端生成，用户不持有。

电路内部计算：

```text
D_Q = XOR_i(Q_i XOR Q'_i)
D_A = XOR_i(A_i XOR A'_i)
accepted = NOT(OR_all_bits(D_Q, D_A))
```

只公开最终一个比特，不公开完整哈希、差异向量或单独的问题/答案匹配结果。
当前每个节点最多一个活跃任务，冲突任务返回 busy，不实现并发队列。认证期间
拒绝覆盖同一用户的注册。已检测的协议错误中止任务，不继续输出成功。

## 存储、重启和兼容性

```text
paper_auth/runtime/
  certs/                         按机器隔离的证书材料
  alice.credential.json          用户独有 q、a
  alice.credential.json.registration.json
  server-state/<server-id>/
    server.lock                  防止同一目录被两个服务器同时使用
    users/<username>.json        当前注册份额
    pending/<username>/<round>.json
    results/<username>/<round>.json
```

运行时自动创建目录。重启不清除注册；下一次有效新注册才替换原记录，不保留
旧注册备份。认证不会覆盖注册。pending 和 results 保留用于审计，已提交轮次
即使崩溃重启也不重新执行，需要新的 round_id。不要删除这些轮次记录后仍宣称
旧轮次不可重放。

集群 schema 已升级为 paper-auth-cluster/v3、消息 version=2、注册记录 v3。
旧 v2 配置需增加控制/MPC 端口及独立节点身份，旧注册需要重新注册。程序不会
猜测旧记录所属批次，也不自动删除旧数据。所有参与方应同时升级。

## Worker、节点数量和测试

worker 只管理本机进程、生成公开配置，不读取份额，不会远程启动其他机器。
手动启动不需要 worker，二者不要同时占用相同端口。

```bash
python3 -m paper_auth.worker --config paper_auth/runtime/cluster.json init \
  --servers 3 --host 127.0.0.1 --base-port 25000 \
  --peer-base-port 25200 --mpc-base-port 27000 \
  --client-host 127.0.0.1 --client-port 26000
python3 -m paper_auth.worker --config paper_auth/runtime/cluster.json start-local \
  --cert-dir paper_auth/runtime/certs --state-root paper_auth/runtime/server-state
python3 -m paper_auth.worker --config paper_auth/runtime/cluster.json wait-local \
  --cert-dir paper_auth/runtime/certs --state-root paper_auth/runtime/server-state
python3 -m paper_auth.worker --config paper_auth/runtime/cluster.json stop-local \
  --state-root paper_auth/runtime/server-state
```

客户端必须传同一 --config。用户地址优先级为显式 --client-config > 集群内嵌
client > config/client.json。N 是底层编译期模板参数，修改 N 时同步更新配置、
证书数量，使用 -DPAPER_AUTH_PARTIES=N 构建 paper_auth_mpc_N；不是只改 JSON。

一键演示接受 `--servers N`，默认 3，最少 2。脚本构建对应人数的程序，生成 N 个节点的
配置和证书，启动本地节点，再为同一个用户 alice 执行注册和认证。每次演示使用独立
临时目录，结束时清理进程和数据。以下命令分别运行默认三方和五方演示。

```bash
bash scripts/local_paper_auth_network_demo.sh
bash scripts/local_paper_auth_network_demo.sh --servers 5
```

客户端保留 IP、端口、秘密分片和认证判定，另外显示以下单轮指标：

- 注册离线计算显示“不适用”。当前在用户提交凭据后生成随机份额，没有单独运行的离线阶段。
- 注册在线计算测量客户端两次 SHA-256 和两组 XOR 分片（含随机数生成）。
- 用户注册等待从客户端解析命令后开始，直到全部节点确认且回执写入；认证等待计到客户端核验所有节点的结果。两者均在打印本轮分片前停止计时。
- 认证离线计时覆盖 AG-MPC 的两次预处理调用；在线计时覆盖输入装载、在线求值和读取判定位。各阶段取本轮各节点最大墙钟时间。原生实例初始化、节点建链和客户端处理计入用户等待。
- 认证服务器间通信量合计控制消息和原生 MPC 的应用层字节，每个方向各计一次，排除客户端流量和 TLS/TCP/IP 开销。终端以 MB 显示，保留六位小数（本实验按 1 MB = 1024 × 1024 B 换算）。电路大小显示一个逻辑电路的总门数及 AND 门数。
- 手动部署需要重新构建对应人数的程序并重启节点。中止或缺少后端统计时，客户端显示相关指标不可用。

注册和认证使用同一份集群配置。每次注册都将问题和答案的哈希分别拆成 N 份，
全部 N 个节点确认后客户端写注册回执。认证时同一组 N 个节点必须全部参与。
改变人数或参与节点后，需要在新集群完整注册。手动管理多个集群时，将配置、证书、
节点状态和客户端注册回执（`--receipt-file`）分别保存在各自的部署目录下。

测试需要允许本地 TCP 监听，先构建两方程序：

```bash
cmake -S . -B build -DPAPER_AUTH_PARTIES=2
cmake --build build --target paper_auth_mpc_2 -j2
python3 -m unittest discover -s paper_auth/tests -v
```

运行 2、3、4、5 方注册和认证集成测试时，先构建对应程序，再启用测试矩阵。

```bash
for n in 2 3 4 5; do
  cmake -S . -B build -DPAPER_AUTH_PARTIES="$n" &&
    cmake --build build --target "paper_auth_mpc_$n" -j2 || exit 1
done
PAPER_AUTH_TEST_MATRIX=1 python3 -m unittest discover -s paper_auth/tests -v
```

## 安全边界

本阶段完成双哈希相等性认证闭环，不代表论文全部多因素协议或完整恶意安全证明。
注册覆盖接口仍是实验接口，不验证账户所有权，不能直接用于生产凭据更新。
当前防止重复轮次执行、混合批次和通道串轮，但 round_id 不是挑战应答机制；
尚未实现防止已泄露份额重新包装成新轮次的完整方案，也没有速率限制。

控制和 MPC 通道校验双方证书，已检测的无效混淆电路标签改为中止。但这些检查
不保证发现恶意服务器替换自己的合法私有输入，也不能保证恶意节点下的可用性。
尚无注册输入承诺/可验证存储、分布式原子注册或全协议安全审计。严格的论文
恶意安全、防重放复现仍需对照原文进一步实现与验证。

## 模拟跨州链路的本机实验

一键运行一组问题与答案认证实验。默认三方，在同一组网络条件下重复注册和认证 3 次：
服务器间和客户端链路的附加 RTT 均为 20 ms，每对链路每方向带宽分别为 2000 和 100 Mbit/s。

```bash
bash scripts/local_paper_auth_netem_test.sh
```

自定义五方、每类链路的 RTT 与带宽：

```bash
bash scripts/local_paper_auth_netem_test.sh --servers 5 --repeats 3 \
  --server-rtt-ms 30 --server-rate-mbit 1500 \
  --client-rtt-ms 40 --client-rate-mbit 80
```

脚本自动构建所选人数的程序，普通用户运行时由 sudo 启动网络实验。需要 iproute2
（ip、tc）、ping、OpenSSL，以及创建命名空间和设置流量控制的系统权限。

客户端及各服务器分别在自己的命名空间运行，经独立交换机命名空间中的虚拟桥通信。
各端点按目的 IPv4 建立独立 HTB 类和 netem 队列。默认服务器间每对链路每方向限速 2 Gbit/s，
客户端与各服务器之间每对链路每方向限速 100 Mbit/s。这是逐对限速模型，多个目的地
并发时允许总出口超过单对上限。两类链路默认每方向各加 10 ms，实际 RTT 还包含原有延迟。
服务器间的 20 ms RTT 来自 MPCAuth §V-B；客户端的 20 ms 是实验假设。

程序先对每对端点 ping 并输出 RTT 统计，再启动认证服务、完成 TLS 就绪探测并执行注册和认证。
安装 iperf3 后加 `--check-bandwidth`，会在认证前分别对一对客户端链路和一对服务器链路
做正反向吞吐测试。论文复现实验应记录实测 RTT 和吞吐。
最后输出各端点在认证实验期间经过 HTB 类的发送字节增量（含注册）；应用层认证通信量仍由客户端单独输出。
不同节点数需构建对应二进制并设置 `--servers N`；结束时清理本轮的节点、网络和临时凭据。
