# 问题与答案认证对比实验

在 MultiAuth 根目录运行。需要 Rust、OpenSSL、CMake、相邻的 mpcauth 工程，以及支持用户和网络命名空间的 Linux、Python 3.12+ 和 iproute2。实验只在新建的网络命名空间中配置回环接口。

```bash
python3 compare.py --nodes 3 5 --runs 3 --warmup 2 --iterations 5
python3 compare.py --nodes 3 4 5 6 7 8 9 10 --runs 5 --warmup 2 --iterations 10
MULTIAUTH_ANSWER=wrong python3 compare.py --network local --nodes 3 --runs 1 --warmup 0 --iterations 2
```

默认构建 release 程序，原生后端按 n 编译到 Cargo 目标目录下的 paired-mpc/bin。可用 `--mpcauth` 指定源码路径。仅在确认二进制已更新时使用 `--native-bin-dir` 跳过 CMake。默认输出到 results 下新目录。若传 `--output`，请指定尚不存在的目录。旧的 `benchmark.py` 仍用于 MultiAuth 批量实验，默认明文 TCP，可用 `MULTIAUTH_CERT_DIR` 指向测试证书目录。配对实验统一使用 `compare.py`。

## 对比范围

- 每个 n 先测 MultiAuth 多数门限，再测 MultiAuth 全员门限和 MPCAuth 全员模式。比较同等在线人数时选后两组。门限组反映减少在线节点后的成本，三组均向 n 台服务器注册，MultiAuth 向所有 n 台分发预处理材料，只有编号 1 至 t 参与在线认证和节点间通信。
- 两套实验使用同一 Rust 客户端和服务器通信框架，安全参数为 128。均在内存保存注册份额，等待所有节点确认。MPCAuth 注册和候选输入使用 SHA-256 和独立随机 XOR 份额，调用相邻工程的 paper_auth 原生 AG-MPC 比较电路。原版 Python 配置读取、持久化、协调和回执文件均排除。不能把这组数据当作原版命令行端到端结果。
- 每个客户端和每个服务器独立运行，节点之间通过 IP/TCP 通信。MPCAuth 每个服务器另有一个本地原生计算子进程，标准输入输出仅传递本节点的控制信息、份额和结果。服务器之间的 AG-MPC 连接使用 TCP。每次运行生成临时测试 CA 和各节点证书，客户端验证服务器，服务器互验，使用 TLS 1.3。只复用连接，每轮重新生成材料和 MPC 状态。
- 默认每方向 10 ms，目标 RTT 为 20 ms。每个方向按节点对限速，客户端与各节点 100 Mbit/s，服务器之间 2 Gbit/s。每对 MPCAuth 服务器的四条通道共享对应方向的限速。程序检查 netem 配置和流量计数。local 仍使用 TLS，但不设置延时或限速。

## 输出口径

每次独立运行注册一次，然后另建认证连接。runs.csv 中每次运行一行。samples.csv 中每次认证一行，包括标记 warmup 的预热轮。summary.csv 同时给出中位数、算术平均和每列各去掉一个最大值和一个最小值后的平均。注册及首次冷认证按独立运行统计，其他认证指标合并同组所有非预热轮。少于三条时截尾平均留空。建议主表使用中位数。各列独立统计，中位数不保证可加。

| 字段 | 范围 |
|---|---|
| registration_cold_ms | 建立 TCP 前至收到全部注册确认，排除进程启动、配置与证书加载 |
| registration_connect_ms | 并行 TCP、TLS 和应用握手的总墙钟时间。tcp_max 和 tls_max 是各阶段最慢连接，可来自不同节点 |
| registration_compute_ms | 客户端哈希、分片、注册帧编码 |
| registration_warm_ms | 注册计算、分发及等待全部确认，复用同一次注册的后半段 |
| auth_setup_ms / auth_connect_ms | 从认证建连至后端就绪 / 客户端连接就绪，二者可重叠 |
| auth_cold_ms | 认证建连开始到首次认证结束，包括首次准备，预热时也保留 |
| prepare_compute_ms | MultiAuth 用户每轮 Dealer.prepare 计算，不含编码和传输。MPCAuth 无此用户计算，留空 |
| offline_ms | 用户开始准备至所有节点确认材料就绪。MPCAuth 包括发起准备、MPC 实例初始化、离线协议和回执 |
| server_init_ms / server_offline_ms | 各节点初始化、服务器离线协议各自的最大用时，包含协议通信。MultiAuth 在客户端生成材料，服务器无对应 MPC 阶段 |
| server_online_ms | 最慢参与节点在线协议耗时。MultiAuth 从收到 epsilon 后执行 authenticate，MPCAuth 从装载电路输入到得到结果 |
| user_wait_ms | 材料就绪后，从用户开始本轮在线操作至所有参与节点返回一致结果，包括掩码交互或候选分片 |
| unprepared_ms | 已建连但无预处理材料时的准备及在线总等待 |
| peer_MB / peer_MiB | 每轮服务器初始化、离线、在线协议发送的应用字节之和，分别除以 10^6 和 2^20。排除连接握手、客户端及协议栈开销。历史表虽标 MB，实际用 MiB |

links.csv 在限速模式记录每次运行每个方向的队列字节增量，包含握手、预热和协议栈开销，不能直接与每轮应用字节比较。按运行拆分的文件在每次完成后写出，便于中途失败时核查。

medians.csv 提供带中文表头的中位数汇总，可直接用 Excel 打开。
