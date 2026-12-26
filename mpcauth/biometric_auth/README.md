# 独立的 128 维生物向量：注册与认证分发

本模块完全独立于 `paper_auth`：不导入其代码，不读写其配置、口令记录、证书或
运行目录，也不启动现有 C++ 比较程序。只需要 Python 3 标准库；测试证书生成需要
系统 OpenSSL。无需 face_recognition、真实图片、MP-SPDZ 或 C++ 构建。

## 当前完成范围

- 用户读取 128 维 JSON 数值向量，定点编码后生成 N 份算术秘密共享。
- 用户绑定指定源 IP:端口，通过 TLS 把各份额直接发给对应服务器。
- 注册时服务器保存自己的基准份额；认证时另存自己的候选份额。
- 绑定用户名、凭据 ID、注册批次、节点身份、集群、编码版本及认证轮次。
- 支持手动启动、重启保留记录、重新注册覆盖，以及 N 个本机进程演示。
- 输出分发起止时间和毫秒耗时；默认完整打印用户向量及每台服务器的 128 维份额。

**默认分发模式只等待存储回执。** 已新增独立 MP-SPDZ/MASCOT 比较模块，包含
128 维秘密范围校验、平方距离阈值判断和真实节点间 TCP/TLS 通信；使用方法见
[独立 MPC 模块](mpc/README.md)。本页原有注册/认证命令的行为保持不变。
认证提交后的状态是 `pending_comparison`，`accepted` 为 null，不是认证通过。
客户端退出码 0 仅表示所有节点已确认存储，退出码 2 表示分发或配置失败。

新增第 1、2 步接入：认证全部分发成功后生成公开任务回执，各服务器可从自己的
注册/候选记录准备绑定版本的 MPC 输入，并手动运行现有比较电路。
详见 [本地存储份额接入](mpc/STORED_INPUTS.md)。手动模式由操作者启动比较；
旧服务器进程需使用新版代码重启，才能与 MPC 运行器共享凭据锁。

默认合成模板的文件格式与 `face_recognition.face_encodings(image)[0].tolist()` 导出的 JSON 一致：
一个人脸对应一个长度为 128 的一维数字数组。生成器先产生含正负值的浮点坐标；
注册和认证客户端读取文件后再统一量化为 16 位小数并生成秘密份额。
这些数值用于测试输入格式和安全距离比较；生成过程无需照片或人脸识别库。

## 多方注册与联合认证网络实验

在 Linux 上安装本项目使用的 MP-SPDZ 运行时（首次可运行
`bash scripts/setup_biometric_mpc.sh`）。分离实验还需要使用 `bash scripts/setup_paper_tls.sh` 构建的 MP-SPDZ v0.4.3 开发目录（含头文件、库、目标文件和 `mascot-party.x`），以及 make、iproute2、ping、OpenSSL 和 sudo。两个实验共享后端安装，各自创建独立证书、材料和状态。一键脚本根据后端编译配置构建带发送字节计数的离线生成器。
在项目根目录运行：

```bash
bash scripts/local_biometric_auth_netem_test.sh --servers 4 --repeats 3
```

受控合成模板实验可在上述命令追加 `--assume-valid-inputs`。客户端在分片前校验注册和认证模板的维度、数值及量化边界。此模式假设所有输入均来自该客户端，MASCOT 只对秘密平方距离执行严格阈值比较。绕过客户端提交份额时，服务器无法保证重构的坐标合法。默认命令仍在 MPC 内验证全部坐标。每组测量目录中的 `policy.json` 记录实际采用的策略，`input_validation: trusted-client` 标识此实验模式。


默认离线生成器 `--wide-edabit shared-buffer` 在十方单机实验中采用早期批次 1024、daBit 补货上限 128、短块及最终二进制批次 4096；其他节点数沿用 16384 的默认批次。它沿用 31 位分块，并在本轮两个离线步骤间共享经过校验的二进制三元组缓冲区，每个三元组只消费一次。需要分别调节短块生成和最终二进制阶段时，可指定 `--limb-batch` 和 `--binary-batch`。手动部署时，各节点使用同一组参数。每轮终端显示最慢节点的离线分项耗时及各节点合计发送量；`offline-profile.jsonl` 保留每节点原始值。[实现和测量说明](mpc/OPTIMIZATION.md)

每轮使用一个新用户、一份 128 维合成注册模板，以及该用户的候选向量。
默认 `--case near` 应通过，`--case far` 应拒绝。客户端通过 TLS 收齐 N 个注册回执，
实验为这一轮分配公开轮次标识，先让 N 个节点在各自网络命名空间中联合预生成算术和二进制材料。各节点只持有本方材料。全部生成进程成功退出后才启动客户端提交候选分片。收齐候选回执后，并发向各节点发送含轮次和注册标识的完成请求。
每个节点从本地记录准备输入，按轮次独占领取材料，使用 `mascot-party.x -F` 在线比较并通过 TLS 返回结果。领取后中止的材料也不得再次使用。
客户端逐项核验身份、轮次、任务 ID 和判定。节点缺失或执行失败会使实验失败。

网络与问题和答案实验共用实现。默认服务器间和客户端链路的**附加 RTT 均为 20 ms**，
每方向各施加一半。服务器间每对链路每方向 2000 Mbit/s，客户端链路 100 Mbit/s。
客户端按连接分配临时源端口，以便连续执行注册、提交和结果查询。
可传入 `--server-rtt-ms`、`--client-rtt-ms`、`--server-rate-mbit`、
`--client-rate-mbit`；`--check-bandwidth` 用 iperf3 核验代表性链路的双向吞吐。
脚本打印所有节点对的 RTT，以及受限队列的发送字节数。后者用于核验流量经过队列，
涵盖整个实验，并非认证阶段的协议通信量。IPv4 拓扑允许 2–253 个服务器，
实际可运行规模受内存、CPU 和超时限制。十方离线默认超时 5400 秒，在线及其他节点数默认 1200 秒，可用 `--timeout` 调整。

终端逐轮输出节点数量、注册等待、认证离线、认证在线、认证等待和服务器间通信量，并给出各指标的算术平均。每次运行在 `biometric_auth/measurements/` 下创建独立目录，`samples.csv` 按轮次顺序写入，`summary.csv` 保存均值。四项时间单位均为 ms。服务器间通信量为所有离线生成节点各自的应用层发送字节数之和，加上在线 VM 报告的一份全局发送总量。在线总量受后端十进制 MB 日志的舍入精度限制。最终按 1 MB = 1024 × 1024 B 换算后显示六位小数。
两项等待时间由客户端从读取本次输入计到收齐并校验对应响应。
离线时间取各节点从启动离线生成器到成功退出的最大墙钟耗时（含后端初始化、协议通信及写出材料）。在线时间取各节点文件模式 VM 报告的在线阶段耗时最大值。用户认证等待从所有节点预处理完成之后开始，包含分发、领取材料、启动在线 VM、计算和判定回传。
证书、编译、网络探测和模板生成均在客户端计时前完成。依次测 3–10 方可运行：

```bash
for n in {3..10}; do
    bash scripts/local_biometric_auth_netem_test.sh --servers "$n" --repeats 3 || break
done
```

手动分离部署时，给每台服务器加 `--require-preprocessed`，并在各自命名空间用相同公开 `--round-id` 启动 `python3 -m biometric_auth.preprocessing`，参数包括 `--config`、`--server-id`、`--state-dir`、`--identity-dir`、`--public-certs` 和 `--timeout`（秒）。全部节点成功退出后，客户端使用同一 `--round-id` 和 `--wait-verdict` 发起认证。新轮次使用新标识。

手动按需模式下，服务器可用 `--identity-dir` 和 `--public-certs` 启用完成请求，
客户端认证加 `--wait-verdict --timeout 1260` 等待比较结束。节点使用已配置的本地 MPC
身份和可信对端证书。默认策略位于 `config/mpc.json`。

## 最快验证

在项目根目录运行：

```bash
bash scripts/local_biometric_auth_network_demo.sh
```

这会生成独立的临时配置与证书，启动三个服务器进程，分发注册向量和另一个
认证候选向量，最后停止本次启动的进程并清理本次临时数据。不会创建长期的
`biometric_auth/runtime`。如端口已被占用：

```bash
python3 -m biometric_auth.demo --servers 5 --base-port 28100 --client-port 29100
```

此演示只管理本机进程，不会远程启动其他机器。

### 一键启动选项

脚本会自动生成本次实验的独立证书、注册/认证向量，启动服务器，等待 TLS 就绪，
然后依次执行注册和认证分发。无需 C++ 构建或提前执行证书命令。
等价 Python 入口仍为 `python3 -m biometric_auth.demo`，支持同样参数。

```bash
# 指定服务器数量和端口；只改变这次生成的配置，不改已有配置文件
bash scripts/local_biometric_auth_network_demo.sh --servers 5 --base-port 28100 --client-port 29100

# 使用已有的本地地址配置；不能与上面的生成配置参数混用
bash scripts/local_biometric_auth_network_demo.sh \
  --config biometric_auth/config/local.json --client-config biometric_auth/config/client.json

# 完成后停止服务器，但保留本次所有数据，打印保存目录
bash scripts/local_biometric_auth_network_demo.sh --keep-data

# 将数据保留到指定的新目录；已存在的目录会被拒绝，不覆盖旧实验
bash scripts/local_biometric_auth_network_demo.sh --output-dir biometric_auth/runtime/experiment-001

# 完成分发后保持服务器运行，Ctrl+C 统一关闭；此模式也会保留数据
bash scripts/local_biometric_auth_network_demo.sh --keep-running
```

保留目录中有 `cluster.json`、`client.json`、`certs/`、`registered.json`、
`candidate.json`、`receipt.json`、各节点状态目录及 `<server-id>.log`。自动生成的
保留目录位于 `biometric_auth/runtime/runs/run-*`，每次独立，不覆盖手动运行目录。

持续运行时，如需再次提交，另一个终端使用本次保留目录（将 RUN_DIR 换成打印的
实际路径）：

```bash
python3 -m biometric_auth.client authenticate \
  --config RUN_DIR/cluster.json --client-config RUN_DIR/client.json \
  --ca-file RUN_DIR/certs/ca.pem --vector-file RUN_DIR/candidate.json \
  --receipt-file RUN_DIR/receipt.json --username alice --credential-id bio_1
```

脚本只启动回环 IP 上的本机进程，分布式配置仍需各机器手动启动。启动前检查
端口冲突；失败或中断时只停止本次启动的子进程，不会结束已有的服务器。
未指定保留选项时，完成后会清理本次临时实验数据。认证仍只完成分发，没有联合比较。

## 手动运行并保留数据

以下命令也在项目根目录执行。

### 1. 生成独立测试证书和向量

```bash
python3 -m biometric_auth.certificates
python3 -m biometric_auth.client generate-vector
```

默认生成 `biometric_auth/runtime/certs` 和 `biometric_auth/runtime/vector.json`。
生成器拒绝覆盖已有向量或非空证书目录。测试证书有效期两天；需要重生成时选用
新的空目录，通过命令参数指定新的证书路径，不会自动删除旧证书。

### 2. 分别打开三个终端启动服务器

```bash
python3 -m biometric_auth.server --server-id bio-001
python3 -m biometric_auth.server --server-id bio-002
python3 -m biometric_auth.server --server-id bio-003
```

每个终端只运行一条命令。服务器持续监听；Ctrl+C 停止，用相同命令重启即可。
可指定 `--state-dir`、`--cert-file`、`--key-file`，每台服务器只使用自己的材料。

### 3. 用户注册、提交认证候选

```bash
python3 -m biometric_auth.client enroll --username alice --credential-id bio_1
python3 -m biometric_auth.client authenticate --username alice --credential-id bio_1
```

两次使用同一个输入文件仍会重新随机分片。第二条命令不会判断两个向量是否相同，
不会输出通过/不通过，只会显示：

```text
认证状态：待联合比较（仅完成分发与存储，尚无认证结果）
```

注册全部成功后，客户端写入 `<vector-file>.registration.json` 回执。默认是
`biometric_auth/runtime/vector.json.registration.json`。回执只含公开元数据，
不含向量和秘密份额。

如果认证输入使用另一个文件，要明确指向原注册回执：

```bash
python3 -m biometric_auth.client generate-vector --output biometric_auth/runtime/candidate.json
python3 -m biometric_auth.client authenticate \
  --username alice --credential-id bio_1 \
  --vector-file biometric_auth/runtime/candidate.json \
  --receipt-file biometric_auth/runtime/vector.json.registration.json
```

一个默认回执只对应一组用户、凭据 ID 和集群；多个账户请指定不同回执路径。
新生成的随机向量不代表同一人的生物特征，目前只用于测试分发和存储。

## IP 和端口在哪里修改

| 场景 | 用户源地址 | 服务器列表 |
| --- | --- | --- |
| 本机默认 | `biometric_auth/config/client.json` | `biometric_auth/config/local.json` |
| 多台机器 | `biometric_auth/config/client.distributed.example.json` | `biometric_auth/config/distributed.example.json` |

- 用户文件 `host`：用户本机实际拥有的 IPv4；`port`：主动连接使用的固定源端口。
- 服务器条目 `host`：客户端访问的目标 IP；`listen_host`：本机绑定地址，可设 `0.0.0.0`。
- 服务器条目 `port`：接收注册/认证份额的 TLS 端口。
- `tls_server_name`：该节点证书的独立 DNS SAN 名称；按 IP 连接，不要求 DNS 解析。
- `server_index`：从 1 开始连续排列；`server_count` 与列表长度一致，至少 2。

默认服务器为 `127.0.0.1:28000–28002`，用户为 `127.0.0.1:29000`，与现有口令
认证默认端口分离。新增 `mpc_port` 为独立比较模块端口，默认 28100–28102；
它与同一条目中的 `host` 配对，不能与现有 TLS 服务监听端口冲突。
目前尚未接入自动节点协调，分发完成后不会自动启动 MPC。

查看真实使用的路径和配置：

```bash
python3 -m biometric_auth.client show-network
```

四台机器部署时，将 distributed 文件中的 IP 改为实际地址，并把同一份服务器
列表复制到四台机器。用户文件只在用户机器使用。每个服务器只部署自己的证书、
私钥和状态目录；用户持有 CA 公钥证书，不要分发 CA 私钥或其他服务器私钥。
每台服务器分别执行（另外两台改为 bio-002、bio-003）：

```bash
python3 -m biometric_auth.server \
  --config biometric_auth/config/distributed.example.json --server-id bio-001
```

用户执行：

```bash
python3 -m biometric_auth.client enroll \
  --config biometric_auth/config/distributed.example.json \
  --client-config biometric_auth/config/client.distributed.example.json \
  --username alice --credential-id bio_1
```

将 enroll 改为 authenticate 即提交候选份额。修改配置示例不会自动启用，必须传
上述参数。跨机器可使用同一端口 28000，防火墙需允许用户连接。客户端结果沿原
连接返回，不需要用户监听回调端口。经过 NAT 后观察到的源 IP:端口可能不同。

测试证书生成器可以按自定义配置签发节点身份：

```bash
python3 -m biometric_auth.certificates \
  --config biometric_auth/config/distributed.example.json --output biometric_auth/runtime/test-certs-new
```

真实部署不要使用这个两天有效的测试 CA。客户端使用 `--ca-file` 指定自己的
可信 CA；服务器使用 `--cert-file` 和 `--key-file` 指定本机证书。

## 向量格式和秘密共享

输入文件必须是 JSON 数组，恰好 128 个数值，不是字符串、对象或 Base64。
当前实验编码配置固定为 `bio-vector-encoding/v1`：

| 参数 | 当前值 |
| --- | --- |
| 向量维数 | 128 |
| 缩放系数 S | 65536，即 16 位小数精度 |
| 舍入 | half-even |
| 合法原始分量 | 严格满足 -8 < y_j < 8，量化后也必须满足该界限 |
| 模素数 p | 2^127 - 1 |
| 共享格式 | 模 p 加法共享，每个域元素 16 字节大端序 |
| 单节点份额 | 128 × 16 = 2048 字节，传输/存储用 Base64 编码 |

这些是本阶段的显式实验参数，不是宣称论文或 MASCOT 必须使用这些参数。
将来接入后端时如改变计算域或精度，需要升级编码版本并重新注册，不能混用。
本版本原始输入不支持超过上述范围的任意数值；请先按照实验需要选择/规范化
向量，不会静默截断越界值。

编码：`z_j = round_half_even(S*y_j) mod p`；负数编码成相应模 p 元素。
用户为每个坐标随机生成前 N-1 份，第 N 份为 `z_j - sum(previous shares) mod p`。
因此 `sum_i share_i[j] mod p = z_j`。注册和每次认证均使用新随机共享，不做 SHA256。

服务器只能校验份额长度、域元素编码及公开元数据，不能根据自己的随机份额判断
完整向量是否在范围内。**分发接口不执行秘密范围检查**，记录明确标注只验证了
共享编码格式；独立 MPC 电路会执行秘密范围检查。存储份额不是 MASCOT 带 MAC
的内部认证份额，本地适配器通过安全输入接口导入后端，不能直接解释为已有认证份额。

## 本地存储与重启

```text
biometric_auth/runtime/
  vector.json                              仅用户持有完整输入
  vector.json.registration.json            用户的注册批次回执
  certs/                                   独立测试证书材料
  server-state/<server-id>/
    server.lock
    registrations/<username>/<credential-id>.json
    pending/<username>/<credential-id>/<round-id>.json
```

每个服务器只存自己的份额，文件权限 0600。注册记录有本节点 registration_id，
所有节点共享客户端 enrollment_id。候选记录绑定注册版本与轮次。

- 重启保留数据；新有效注册原子替换该用户/凭据的旧注册，不保留旧注册备份。
- 认证候选单独保存，不覆盖基准。同轮次相同内容可幂等返回 already_pending；
  同轮次不同内容、旧注册批次或错误节点会拒绝。这里不发放任何认证成功凭证。
- 配置改变后旧记录不能直接混用；重新完整注册。
- 多节点注册不是原子事务；失败时报告哪些节点已确认存储，不写新的成功回执，
  不自动回滚已成功的服务器。应修复故障后重新完整注册。
- 注册覆盖没有账户所有权验证，属于实验接口，不能直接投入生产。

默认打印用户的原始 128 维向量，以及各节点已确认存储的 128 维份额。每行 4 个
数值，维度编号从 `[001-004]` 到 `[125-128]`，不省略分量。客户端展示本次用户
输入和全部节点的对应份额，服务器仅展示自己收到并保存的份额，不接收原始向量。
注册和认证候选分别标记；认证阶段打印的是新候选份额，不代表覆盖了注册基准。

份额用模 p 的完整十进制整数显示，不是浮点特征值，也不再是一整串 Base64。
网络传输和磁盘文件仍使用原来的 Base64 编码，协议和数据格式没有改变。
一键脚本终端会显示客户端汇总，各服务器自己的输出仍写入各节点日志。

这些输出包含秘密材料，收集全部份额可以重建量化后的向量，请勿公开日志。
性能测试或不想显示敏感数据时，可对客户端、服务器或一键脚本使用 `--hide-sensitive`：

```bash
bash scripts/local_biometric_auth_network_demo.sh --hide-sensitive
```

一键脚本会同时隐藏客户端的向量/份额和服务器日志中的份额。手动启动时则需在
客户端和每个服务器分别指定。旧 `--show-shares` 参数仍兼容，但现在默认已显示。
耗时以毫秒显示，仅是本阶段分发/存储耗时，不包含尚不存在的生物识别或 MPC 比较。
终端/日志输出耗时也包含在当前计时中；比较性能时请统一关闭敏感输出。

## 测试

```bash
python3 -m unittest discover -s biometric_auth/tests -v
```

测试包括 2/3/5 方共享的数学正确性、负数与量化、错误维度/非有限值/越界值、
错误节点/参数、幂等和重复轮次、三个不同回环 IP 上的 TLS 进程、用户源端口绑定、
认证不覆盖注册、服务器重启、新注册覆盖、部分分发失败不更新成功回执。
重建只存在于测试中，用于确认份额正确；应用服务器和演示程序不重建向量。
