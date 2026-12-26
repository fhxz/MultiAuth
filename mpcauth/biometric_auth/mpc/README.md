# 独立 128 维 MPC 比较（MP-SPDZ / MASCOT）

本模块完成参数固定和独立比较；原注册/认证服务仍负责分发与存储，不自动启动比较。
不接入图片、不使用口令模块、不恢复向量做服务器端明文比较。

已新增从各节点本地注册/认证存储准备输入的手动接口，见
[STORED_INPUTS.md](STORED_INPUTS.md)。原 `demo/prepare` 仍是合成向量实验；
新接口使用 `mpc_store create-task/prepare-node`，复用 `mpc run`，不需要集中读取服务器份额。
尚无自动节点协调、客户端结果回传或离线材料池。

## 参数与地址

- 参数：`biometric_auth/config/mpc.json`。
- 节点地址：原 `biometric_auth/config/local.json` 的 `host` 和新增 `mpc_port`。
- 用户到服务的 TLS 端口 `port` 仍为 28000、28001、28002。
- 独立 MPC 端口为 28100、28101、28102，IP 都是 127.0.0.1。
- 分布式示例：`biometric_auth/config/distributed.example.json`。

不能让两个不同进程同时监听同一 IP:端口；TLS JSON 服务和 MASCOT 线协议也
不同。因此本阶段为其配置独立端口。不要只改 `port` 来调整 MPC 地址。
MASCOT 原生监听可能绑定所有网卡；`host` 是其他参与方连接的地址，现有服务的
`listen_host` 不控制原生后端。真实部署须使用主机防火墙限制 MPC 端口来源。

固定维度 128、S=65536、p=2^127-1、半偶舍入、严格 -8<x<8；量化整数也需在
严格边界内。默认欧氏距离阈值 tau=0.6 仅为合成实验参数，不是经过校准的人脸阈值。
实际计算 D=sum((X-Y)^2)，接受条件为范围合法且 D<T，T=ceil(S^2*tau^2)。
默认 T=1546188227。用十进制字符串配置阈值，避免二进制浮点舍入歧义。
其他编码参数为 v1 固定合同，随意修改会被拒绝。修改阈值后必须生成新实验包。

```bash
python3 -m biometric_auth.mpc parameters
```

## 安装与编译

固定使用 MP-SPDZ **v0.4.3**，官方 release 的 SHA-256 在安装脚本中固定。
Linux x86_64 可直接使用官方预编译包；无需系统级安装。需要 Python 3、OpenSSL、
curl、tar、sha256sum。其他平台请构建 v0.4.3 的 mascot-party.x。
运行器在 CPU 支持时优先选用官方 Linux-adx 优化版本，否则选择 Linux-amd64。

```bash
bash scripts/setup_biometric_mpc.sh
python3 -m biometric_auth.mpc build
```

默认位置 `biometric_auth/runtime/mp-spdz-0.4.3`。已有安装可传
`--spdz-home /absolute/path/to/MP-SPDZ`；需同时包含 compile.py、Compiler 目录
和 mascot-party.x（或官方包的 bin/Linux-amd64/mascot-party.x）。
不要使用半诚实后端、Fake-Offline、预生成假三元组或复用已消费的预处理材料。

## 本机一键实验

```bash
bash scripts/local_biometric_mpc_demo.sh --case same
bash scripts/local_biometric_mpc_demo.sh --case near
bash scripts/local_biometric_mpc_demo.sh --case far
```

默认阈值下分别预期通过、通过、不通过。注册模板由 128 个正负浮点坐标组成。same 使用相同数值，near 和 far
沿各坐标原符号分别增加 0.025 和 0.125 的幅度，对应量化前的欧氏距离约为 0.283 和 1.414。每次重新分片、生成测试节点证书、启动三个独立 Python/原生
参与方，通过显式 HOSTS 文件中每行 IP:端口建立 TCP/TLS 连接。
不是依赖共享内存的模拟器。演示只支持回环 IP，不会替你远程启动进程。

```bash
python3 -m biometric_auth.mpc demo \
  --registered-vector /path/to/registered.json \
  --candidate-vector /path/to/candidate.json \
  --output-dir biometric_auth/runtime/mpc-custom-001 --timeout 300
```

两个文件均为 128 个数值的 JSON 数组，必须一起指定。目录必须不存在。
退出码 0 表示计算完成（不代表必然通过），2 表示失败，130 表示中断。
判断认证结果请查看终端或各节点 `result.json` 的 `accepted`。

## 手动启动与跨机器部署

先生成实验包：

```bash
python3 -m biometric_auth.mpc prepare \
  --output-dir biometric_auth/runtime/mpc-manual-001 --case same
```

在三个终端分别运行（每个终端一条）：

```bash
python3 -m biometric_auth.mpc run --server-id bio-001 --node-dir biometric_auth/runtime/mpc-manual-001/bio-001
python3 -m biometric_auth.mpc run --server-id bio-002 --node-dir biometric_auth/runtime/mpc-manual-001/bio-002
python3 -m biometric_auth.mpc run --server-id bio-003 --node-dir biometric_auth/runtime/mpc-manual-001/bio-003
```

后续部署三台机器：

1. 修改 distributed.example.json 的各节点 host、mpc_port。不同机器可都用 28100。
2. prepare 时加 `--config biometric_auth/config/distributed.example.json`。
3. **只把 bio-001 子目录给服务器 1，bio-002 给服务器 2，依次类推**。
   每个包只含该节点自己的两组份额和私钥，另含所有参与方的公钥证书与公共程序。
4. 每台机器安装相同版本后端和本项目代码，分别执行 run，--node-dir 用本机路径。
5. 防火墙允许参与服务器之间访问指定 MPC 端口。无需共享目录、无需 DNS、
   无需独立 Server.x，也不会使用默认 5000 端口发现节点。

实验包包含固定拓扑/策略摘要，生成后不要修改 hosts.txt、manifest 或程序来换 IP；
应修改配置后重新 prepare。协议在 MPC 中核对各方输入的公共任务摘要。
测试证书有效期 30 天，仅供实验；真实部署应使用受控的节点密钥配置和可信分发。
实验准备端持有原始合成向量以及所有节点包，相当于客户端/实验部署者，不是服务器。
不要把整个实验根目录复制给任一服务器。

## 计算与安全边界

compare.mpc 将各节点普通加法份额作为 MASCOT 私密输入，在 MPC 内求和。
全程保持向量秘密状态，不把普通份额误当作带 MAC 的内部份额。

每个秘密坐标 z 的范围检查先取 u=(z+2^19-1) mod p，并对完整 127 位分解。
只有高 107 位全零且低 20 位不全为一时才合法。这等价于
-2^19<z<2^19，不能用只检查低位或普通小整数比较代替。
范围检查使用 MP-SPDZ 官方混合电路：MASCOT 的算术域与其恶意安全二进制搭档
Tinier，通过真实 edaBit/daBit 转换。所有 127 位仍被检查，并未截掉高位。
先在秘密状态下 AND 全部范围检查位得到 v，只把这个总合法位转换到算术域。
随后在素数域计算平方和 D_raw=sum((X_i-Y_i)^2)，再计算 D_safe=v*D_raw。
当 v=1 时，D_safe 等于合法平方距离；当 v=0 时，即使中间平方和发生模回绕，
D_safe 也等于零。最终输出 v*[D_safe<T]，保证非法输入仍被拒绝。
合法平方距离严格小于 2^47。只公开公共任务摘要及最终认证位，不公开向量、距离或合法位。
任务摘要仅来自公开 manifest，直接通过认证输入打开并比较完整 127 位，
不再为其执行秘密全域相等性电路。MAC 检查和摘要不一致时的中止逻辑仍保留。

运行器使用 -e（TLS）、-d（直接节点间通信）、-ip（显式 IP:端口）、-P（精确模数），
并使用 -b 8192、-B 5 进行批处理；统计安全参数仍为 40，按需生成真实材料。
其中 -b 为普通批次设置，-B 为官方 sacrifice 桶设置，不是安全位数；
转换材料另有后端规定的最低批次，并非恰好需要多少就生成多少。
必须等原生进程成功退出，完成包括延迟 MAC 检查在内的
协议校验后才接受结果；日志提前出现一行结果不算成功。

每个包单次使用：包括中止后也需生成新包。started.json 防止重复运行同一任务。
此标记不是完整认证防重放机制。原 `demo/prepare` 不绑定注册存储；新增
`mpc_store` 接口可绑定本节点注册与 pending 记录（见 STORED_INPUTS.md）。
尚无生产账户授权、自动就绪协调、客户端结果查询和多轮并发调度。
恶意节点可能提交与保存记录不同的输入或拒绝合作；MPC 不自动解决这两件事。

结果文件保存最终位、任务标识、状态、起止时间和毫秒耗时；新增 timing 字段保存
后端原生离线、在线、初始化及 VM 总时间。mpc.log 保存后端诊断。
一键演示还生成 timing-summary.json，保存每个节点的统计和各项最大值（不求和）。
当前总耗时包含按需预处理及连接，不声称是论文的单独在线耗时。
当前已优化电路与批次，历史基线和优化实测分别见 [TIMING.md](TIMING.md)
与 [OPTIMIZATION.md](OPTIMIZATION.md)。混合电路不应只统计算术三元组：
result.json 的 timing 同时记录 bit_triples、dabits、edabits（若日志提供）。
这些是电路消费量，生成它们所需的内部校验及多生成的未消费材料仍计入实际耗时和通信。
跨机器可能明显更慢，可用 `--timeout 1800` 调整上限。
源码改变后须重新 prepare 或 demo；不能复用旧编译包/已执行任务。
不要收集或公开所有节点输入文件；它们共同可恢复特征向量。

## 离线／在线计时与论文比较

运行命令不变，默认启用原生 `-v` 统计，终端单独打印离线、在线和初始化耗时，
单位均为毫秒。详细实测及局限见 [TIMING.md](TIMING.md)。

原生 `ThreadQueue` 记录在线区段及区段内的预处理计时器，后端从在线区段中扣除
实际预处理，输出 `Spent ... on the online phase and ... on the preprocessing/offline phase`。
Python 解析这个单执行线程分类结果，不拿进程总时间减去估计数值，不使用 CPU 时间。
在线统计包含后端的输入、协议计算和相应的最终完整性检查。
后端初始化与进程总时间另列，不能假定它们与各项独立最大值严格相加。

**这是按需执行过程中的分阶段累计耗时，不是两个已物理分开的运行阶段。**
用户当前仍需等待预处理完成；打印约 0.3 秒在线时间不意味着端到端认证只需 0.3 秒。
后续若要预先完成真实离线材料，再仅运行在线阶段，需要另行实现安全预处理存储
与一次性消费；本次不使用假材料、不重复使用材料。
旧日志没有分类信息时不会补造数据；重新运行即可生成统计。
多执行线程统计属于累计工作量，解析器会明确标记不支持，不把它冒充阶段延迟。

## 验证

```bash
python3 -m unittest discover -s biometric_auth/tests -v
BIO_MPC_INTEGRATION=1 python3 -m unittest biometric_auth.tests.test_mpc -v
```

集成测试使用 127.0.0.1:28300–28302，真实执行 MASCOT，包含相同、接近、不同、
负数及非法大整数（两个非法向量距离为零仍必须拒绝），并覆盖正负范围边界、
域中点、D=T-1、D=T、D=T+1、任务不一致和超时中止。默认测试不下载后端。

官方参考：
- https://github.com/data61/MP-SPDZ/releases/tag/v0.4.3
- https://mp-spdz.readthedocs.io/en/latest/runtime-options.html
- https://mp-spdz.readthedocs.io/en/latest/io.html
