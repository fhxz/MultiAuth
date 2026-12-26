# MultiAuth 生物认证实验

实现依据为 `MultiAuth_paper (1).pdf` 的 IV-B、IV-C、IV-E。图 3 和 IV-E 结尾的比较调用统一为 IV-C 的 **AuthCompare**。默认 `all` 在注册、准备、在线距离计算和算术比较中均使用全部 n 台服务器。Shamir 多项式次数为 t−1。可选 `threshold` 仅让前 t 台服务器参与在线协议，用作补充实验。在线人数固定，断线时中止本次实验，不自动更换节点。

## 运行

在 MultiAuth 工程根目录运行。数据生成和测量调度使用 Python 3.12，认证计算与节点通信使用 Rust。需要 Rust 1.89 或兼容版本、OpenSSL 及其开发库、相邻的 mpcauth 工程。默认限速实验还需要 Linux 用户及网络命名空间、iproute2 和 netem。测试证书仅在临时目录内有效。CSV 和 Excel 输出使用 Python 标准库。

```bash
# 使用 MPCAuth 生成或校验共享样本，已存在的目录不会被覆盖
python3 -B biometric_dataset.py --count 10
# 三种候选样本和两种参与模式，使用本机 TCP/TLS
python3 -B biometric_benchmark.py --network local --nodes 3 --mode all threshold \
    --case same near far --runs 1 --warmup 0 --iterations 2
# 论文主实验，每组使用样本 001 至 003，默认输出到 results 新目录
python3 -B biometric_benchmark.py --nodes 3 4 5 6 7 8 9 10 --mode all \
    --case near --runs 3 --warmup 2 --iterations 5
# 仅让前 4 台服务器执行在线协议，仍向 7 台分发
python3 -B biometric_benchmark.py --nodes 7 --threshold 4 --mode threshold
# 回归验证
cargo test --release --locked
python3 -B -m unittest test_compare test_biometric
```

默认安全参数为 128，t 为 n 整除 2 后加 1。可传 `--dataset` 指定另一份样本目录。独立运行次数不能超过目录中可用的样本数。要扩充样本库，可以用 `biometric_dataset.py --dataset 新路径 --count 50`。组间使用相同编号，组内每次独立运行使用一个注册模板和一个认证模板，重复认证时重新生成所有随机材料。若每个样本只做一次认证，可用 `--iterations 1 --warmup 0`。预热轮和正式轮使用同一组进程和连接。

### 与 MPCAuth 共用同一份输入

在相邻的 mpcauth 根目录中，可以给原有的生物认证脚本传入共享目录。运行完整 MASCOT 对比另需原工程的 MP-SPDZ 环境和网络权限。

```bash
bash scripts/local_biometric_auth_netem_test.sh --servers 3 --repeats 3 \
    --dataset ../biometric_dataset --case near --assume-valid-inputs
```

没有传入 `--dataset` 时，MPCAuth 继续使用随机输入。传入时，MPCAuth 逐字节复制共享 JSON 到客户端输入路径，在结果目录的 samples.jsonl 中记录文件摘要，分别与本项目 runs.csv 的 enrolled_sha256、probe_sha256 对照。历史实验没有保存原始模板，不能事后对齐历史输入。两边仍采用各自的共享协议和有限域，实验计时口径也要单独核对。

### 输入和判定

- 数据由 MPCAuth 原始 synthetic_face_encoding 和 synthetic_candidate 生成，为 128 维合成向量。same 与注册相同，near、far 分别沿符号方向增加绝对值 0.025、0.125。测试认证协议性能，不测人脸检测、活体检测、真实识别率或误识率。
- 每个数值严格位于 (−8,8)，乘 65536 后按十进制半偶舍入，舍入后的绝对值小于 524288。Rust 从原始 JSON 数字读取，单个数字最多 256 字节。负整数映射为 Scalar 的加法逆元。编码后的平方距离小于 2^47。
- 阈值为 ceil(0.6² × 65536²) = 1546188227。仅严格小于时通过。掩码按 BLS12-381 标量域的 255 位规范小端表示分解，比较时从最高位计算。协议中只打开经过掩码的中间值和最终比特。输入检查由受信任客户端执行，与 MPCAuth 的 trusted-client 模式相同。
- `bio_verify` 只用于离线核对合成样本，会输出带符号编码，不应处理真实用户数据。实验服务器不调用该程序。Python 参考判定只检查样本与测量结果，未参与服务器判定。

## 代码与协议

| 步骤 | 实现 | 用途 |
|---|---|---|
| 1 | biometric_dataset.py，src/biometric/encoding.rs | 校验 SHA-256、坐标和阈值 |
| 2 | src/tools/auth_open.rs，src/arithmetic/share.rs | 动态批量打开、MAC、承诺和认证线性运算 |
| 3 | src/arithmetic/multiply.rs，src/biometric/distance.rs | Beaver 乘法和一次打开两个 128 维掩码差值的内积计算 |
| 4 | src/arithmetic/prefix.rs，compare.rs | 两组 LTBits 并行执行，输出 v−u+b |
| 5 | src/biometric/preparation.rs，messages.rs | 分发、序号校验和一次性领取 |
| 6 | src/biometric/authentication.rs | 在线秘密距离及阈值比较 |
| 7 | src/bin/bio_client.rs，bio_server.rs 及 src/biometric 下的 client、server | 独立进程和 TCP/TLS 认证 |
| 8 | biometric_benchmark.py，biometric_report.py | 限速实验、流量核验、CSV 与 Excel |

固定实验用户编号为 1。每次启动使用新的注册随机数和 MAC 密钥。消息头包括用户编号、128 位注册随机数和单调递增的材料编号。每次预处理生成输入掩码、一个内积三元组、域掩码及其 255 个认证比特、2,032 个认证乘法三元组和 4,322 个普通打开三元组。服务器每次仅保留一份待用材料，收到在线请求后先移除再验证。发生错误时本次进程退出，拒绝继续使用残余材料。每台服务器接收注册帧 8,256 字节、每轮准备帧 846,112 字节，均已计入 32 字节帧头，另有各 32 字节回执。

### 通信和计时

IV-C 的两组比较按 Sklansky 前缀网络分为 8 层。每层批量打开乘法两侧的掩码差值。一次认证共 11 批打开，分别为距离一批、m 一批、乘法 8 批和最终结果一批。每批执行 IV-B 的 4 轮交互，随后节点互验按发送者编号排序的累计消息摘要。另有一次在线会话确认，一共 56 轮服务器交互。摘要核对是实验中的额外一致性检查。每轮每个方向的服务器应用流量为 4,322 × 160 + 12 × 32 = 691,904 字节，按实际参与人数 k 乘以 k(k−1)，通过 Link 计数器和 netem 方向计数复核。

- TCP 连接走独立 IP 回环链路，客户端验证服务器证书，服务器之间用双向 TLS 1.3。默认单向延时 10 ms，客户端与各服务器每方向各 100 Mbit/s，服务器对每方向各 2 Gbit/s。检查实际队列参数和流量。local 模式不设置限速或延时。
- runs.csv 的 input_ms 包括两份文件的读取与定点编码。冷注册从连接前到全部确认，热注册从生成份额到全部确认，两者排除输入加载。冷认证从重建认证连接开始到首次判定，包含第一轮准备，即使第一轮为预热也保留冷启动数据。
- samples.csv 的 prepare_compute_ms 仅计生成材料和分片。distribution_ms 包含序列化、并发分发、解析和回执。offline_ms 覆盖两项。server_online_ms 从收到完整 ε 到核心判定完成。user_wait_ms 从材料就绪后发起请求到全部参与节点返回一致结果，包含会话确认和客户端掩码交互。unprepared_ms 包含整轮离线和在线时间。
- nodes.csv 保留节点数据。按轮汇总时各服务端耗时取各自的最大值。authopen_ms 已包含在距离和比较时间中，不能重复相加。peer_bytes 仅累计节点间应用发送字节，每条消息计算一次。客户端通信量为收发合计。links.csv 是含握手、预热和协议开销的整次运行队列计数。
- summary.csv 对非预热认证轮和独立注册分别计算中位数、平均值、每列去掉各一个最大最小值后的平均值。少于三个值时去极值均值留空。medians.csv 和 MultiAuth-Biometric.xlsx 使用中文表头。若使用了 `--csv-only`，可运行 `python3 biometric_report.py 结果目录` 另行生成，默认不覆盖已有文件。

本项目为单机多进程实验实现。依赖诚实的客户端生成合法认证材料，注册与去重状态仅存在于进程内。协议异常时中止整个会话。没有实现持久化、真实用户身份管理或生产环境的密钥隔离。

## 两种人数的配对报告

对两种模式分别执行相同参数的实验，使用不同的输出目录。在两个目录都有 summary.csv 后合并工作簿。合并前核对程序二进制摘要、网络设置、每组注册和候选样本摘要，以及实验次数。

```bash
python3 -B biometric_report.py results/biometric-all \
    --compare results/biometric-threshold --output results/paired-face.xlsx
```

本次正式结果位于 `results/biometric-all` 和 `results/biometric-threshold`。对比工作簿为 `results/MultiAuth-Biometric-Comparison.xlsx`。`results/biometric-cases` 是三类合成模板的本地 TLS 判定测试，未限速。初版采样验证文件位于 `results/biometric-pilot`，不参与正式汇总。
