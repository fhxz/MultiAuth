# 第 1、2 步：认证任务绑定与本机存储份额接入

本阶段不改变 compare.mpc 的电路、量化、阈值规则或恶意安全校验。
新增 `python3 -m biometric_auth.mpc_store`，把现有注册/认证分发保存的份额接入原 MASCOT 运行器。
不再为这条路径调用 `prepare` 生成新向量或重新分片；不收集其他节点的份额。

已实现：公共任务格式、节点身份准备、本地份额校验/冻结、运行时注册版本锁定、手动比较验证。
尚未实现：服务器 READY/START 自动协调、客户端查询/接收最终认证结果、离线材料池、并发任务调度。
原客户端仍返回 `pending_comparison`；手动 MPC 结果不回写成客户端认证成功。

## 标识与任务绑定

| 字段 | 作用 |
| --- | --- |
| username / credential_id | 用户与生物凭据 |
| enrollment_id | 客户端已有的注册批次；所有节点共同的注册版本 |
| registration_id | 每个节点已有的本地注册版本；不可当作跨节点相同的版本 |
| round_id | 客户端已有的本次认证轮次 |
| job_id | 公共任务其他全部字段的规范 JSON SHA256 |

公共 `bio-mpc-job/v2` manifest 绑定上述共同标识、完整有序节点配置（含服务/MPC端口）、
参数、当前电路源码摘要、编译程序摘要及全部节点公钥证书指纹。各节点的本地
registration_id 只放在自己的输入快照，不要求其他节点有相同 registration_id。
原电路已有的四个任务摘要输入同时绑定这些新字段，不需要修改 MPC 电路。

`job_id` 是一致性标识，不是客户端授权凭据。公共包仍须通过可信方式分发，
各节点用自己的 `--config` 和 `--policy` 审批参数；不能把一个陌生人的任务包当作授权。

## 手动操作示例：本机三节点

从项目根目录执行。已有后台服务器需要先用更新后的代码重启，以便遵守新的凭据锁。
重启不删除原注册/候选记录。不同机器部署时各节点执行自己的命令、使用自己的本地路径。
以下示例使用默认配置：TLS 服务端口 28000–28002，MPC 端口 28100–28102。
自定义路径与配置须在每一步对应一致，尤其 `--state-dir` 必须指向正在使用的真实存储目录。

### 1. 照常注册、分发认证份额，并保存公开回执

使用现有客户端/服务器启动方法（见上级 README）。例如服务器已启动且用户向量已存在时：

```bash
python3 -m biometric_auth.client enroll --username alice --credential-id bio_1 --hide-sensitive
python3 -m biometric_auth.client authenticate --username alice --credential-id bio_1 \
  --submission-file biometric_auth/runtime/auth-001.json --hide-sensitive
```

只有全部服务器确认存储后，客户端才生成 `bio-vector-submission/v1` 回执。
回执包含用户/凭据、注册批次、认证轮次、编码、集群摘要和已确认的节点列表，
不包含向量或秘密份额。它是分发凭据，不是认证通过凭据。
省略 `--submission-file` 时，会在注册回执旁生成带 round_id 的独立文件并打印路径。
已有 submission 文件不会被覆盖；每次新认证用新的文件名。

### 2. 各节点仅生成自己的 MPC 身份（一次性实验配置）

```bash
python3 -m biometric_auth.mpc_store init-node --server-id bio-001 \
  --output-dir biometric_auth/runtime/mpc-identities/bio-001
python3 -m biometric_auth.mpc_store init-node --server-id bio-002 \
  --output-dir biometric_auth/runtime/mpc-identities/bio-002
python3 -m biometric_auth.mpc_store init-node --server-id bio-003 \
  --output-dir biometric_auth/runtime/mpc-identities/bio-003
```

真实分布式部署分别在三台服务器执行对应命令，不要在协调节点生成/收集其他节点私钥。
bio-001 对应 P0、bio-002 对应 P1，依次类推。每个身份目录只有自己的证书、私钥和身份元数据。
它们是独立于服务端口 TLS 的 MASCOT 测试证书，有效期 30 天；输出目录必须不存在。
有效身份可用于新的任务，但已经消费的 MPC 随机材料不可复用。

仅收集公钥证书到任务准备机器（本机演示示例）：

```bash
mkdir -p biometric_auth/runtime/mpc-public
cp -n biometric_auth/runtime/mpc-identities/bio-001/P0.pem biometric_auth/runtime/mpc-public/
cp -n biometric_auth/runtime/mpc-identities/bio-002/P1.pem biometric_auth/runtime/mpc-public/
cp -n biometric_auth/runtime/mpc-identities/bio-003/P2.pem biometric_auth/runtime/mpc-public/
```

不得复制 `.key` 或整个身份目录。证书轮换时使用新的公钥汇集目录，不要误用旧证书。
接口拒绝含额外私钥块的混合 PEM 文件。

### 3. 生成公共任务包

```bash
python3 -m biometric_auth.mpc_store create-task \
  --submission-file biometric_auth/runtime/auth-001.json \
  --public-certs biometric_auth/runtime/mpc-public \
  --output-dir biometric_auth/runtime/public-task-001
```

需要已安装的 MP-SPDZ；使用当前电路编译缓存。包内只有 manifest、程序、构建信息和公钥证书，
可以把同一个包通过可信部署渠道分发给所有节点。生成任务包不需要服务器状态目录，
不读取任何节点份额或私钥。创建后不要编辑 manifest/程序来改变参数，应生成新认证任务。

### 4. 每台服务器准备自己的 MPC 输入

```bash
python3 -m biometric_auth.mpc_store prepare-node --server-id bio-001 \
  --task-dir biometric_auth/runtime/public-task-001 \
  --state-dir biometric_auth/runtime/server-state/bio-001 \
  --identity-dir biometric_auth/runtime/mpc-identities/bio-001
```

服务器 2、3 分别将三个 `bio-001` 改为自己的 ID。不同机器上的公共包、本地状态、身份目录
可以在不同路径；每个节点的 `--state-dir` 只能是该节点自己的存储。
输出路径为 `<state-dir>/mpc-jobs/<job_id>`，并打印完整的手动运行命令。
同一认证轮次只能准备一次：已准备成功直接使用该路径，不要再次准备。

此步骤验证当前注册/候选记录的用户、凭据、共同注册批次、本地注册 ID、节点身份、编码及轮次，
再把两个 Base64 份额分别解码为 128 个域整数。不会解码成完整特征向量，也不会重新随机共享。
输入快照和本地私钥为 0600；节点目录不含其他节点的私钥或份额。

### 5. 可选：手动验证比较（尚无自动协调）

在各节点终端执行准备阶段打印的命令，示例如下；将 JOB_ID 替换成真实任务编号：

```bash
python3 -m biometric_auth.mpc run --server-id bio-001 \
  --node-dir biometric_auth/runtime/server-state/bio-001/mpc-jobs/JOB_ID
```

其他节点改为对应 ID/本地路径，同时启动。必要时传 `--timeout 600`。
仍通过配置的 IP:mpc_port 做真实 TCP/TLS MASCOT 通信；不使用共享内存恢复向量。
结果写入各节点的 `result.json`，其中带 authentication 绑定信息，原生计时仍以毫秒输出。
正常拒绝是 `status=completed, accepted=false`；启动后协议失败是 `status=aborted, accepted=null`。
启动前的版本/文件校验失败直接报错，不生成通过结果。
此时客户端仍只知道“提交成功”，不能把其中一个节点的输出当作完整认证服务响应。

## 注册覆盖、重复运行和故障语义

- 准备输入时读取一致快照。准备后若发生新注册，旧任务启动时会被拒绝；提交新的认证轮次即可。
- 真正运行时持有该用户/凭据的跨进程文件锁，直到原生进程退出、结果/校验处理结束。
  同凭据的注册覆盖、认证写入或另一 MPC 运行会立即收到 busy 错误，不在后台排队。
- 操作系统在进程退出时释放锁；任务的 `started.json` 仍永久阻止重复运行，包括中止后的重试。
- 本地 `mpc-rounds` 还绑定轮次、任务和输入摘要，阻止为同一候选再准备另一个任务。
  复制节点任务目录到别处运行会被拒绝；应在最终部署机器上执行 prepare-node。
- 若准备过程异常退出留下不完整目录，不自动覆盖/回滚。重新提交新轮次，并使用新的公共任务。
- 服务重启仍保留原记录。所有参与进程必须使用新版代码；旧版服务器不会遵守此文件锁。

这些机制保护正常节点上的状态一致性，不是恶意服务器输入承诺的密码学证明。
控制机器的恶意节点仍可能改写代码/磁盘或拒绝合作，MASCOT 不自动证明其输入就是历史注册份额。
尚未实现注册所有权授权、请求签名、完整结果防重放和分布式提交事务，不能直接用于生产账户。

## 验证

```bash
python3 -m unittest discover -s biometric_auth/tests -v
BIO_MPC_INTEGRATION=1 python3 -m unittest biometric_auth.tests.test_mpc_store.StoredInputIntegrationTests -v
```

新增测试覆盖公开包无份额/私钥、原样导入、错误身份/版本/参数、缺少候选、快照被改动、
任务复制、重复准备以及真实跨进程覆盖冲突。
集成测试启动三个不同回环 IP 的 TLS 服务，分发注册和认证份额，再在三个原生 MASCOT 进程
中使用本机存储数据进行相同向量通过、不同向量拒绝测试，并验证成功后不能重跑。

本次验证：常规测试发现 44 项，40 项通过、4 项真实 MPC 测试按默认开关跳过；
另单独启用并通过上述存储接入集成测试，真实完成通过/拒绝两个三方比较场景。
