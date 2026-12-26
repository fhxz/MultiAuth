SMS 实验入口见 [sms_auth/README.md](sms_auth/README.md)：已实现独立份额预置、节点服务、
N 方状态检查、TLS-in-SMPC 网关探测、秘密挑战、节点专属响应，以及独立模拟短信网关上的
投递和用户响应验证闭环。运行 `bash scripts/local_sms_auth_demo.sh --parties 3 --authenticate`。
重复实验及 CSV/JSON 测量报告见 [sms_auth/BENCHMARK.md](sms_auth/BENCHMARK.md)。
TLS-in-SMPC 各方流程、Handshake / Data Exchange 计时口径与 2–5 方实测见
[tls_smpc/BENCHMARK.md](tls_smpc/BENCHMARK.md)。
新增 TLS 1.3 论文对比路径及离线/在线计时入口见
[tls_smpc/paper/README.md](tls_smpc/paper/README.md)，使用真实 MASCOT 预处理和固定 SMTP 交易。
功能验证和分阶段结果见 [TLS 1.3 验证报告](tls_smpc/measurements/20261126-paper-tls13/RESULTS.md)。

Email 实验模块见 [email_auth/README.md](email_auth/README.md)：当前完成 N 方配置、
节点私有邮箱份额数据结构及实验接口定义，尚未实现 SMTP 投递或 Email 认证。
可运行 `python3 -m email_auth inspect --config email_auth/config/parties-3/deployment.json` 检查配置。

### Step 1: install AWS Lambda runtime
```bash
$ git clone https://github.com/awslabs/aws-lambda-cpp.git
$ cd aws-lambda-cpp
$ mkdir build
$ cd build
$ cmake .. -DCMAKE_BUILD_TYPE=Release
$ make && make install
```

### Step 2: building the executables
```bash
mkdir build
cd build
cmake ..
make -j
```

### Packaging the executables
Run the following script:
```bash
bash package_lambda.sh
```

### Updating the codes on AWS Lambda
One way to update the code is to use the AWS cli:
```bash
aws lambda update-function-code --function-name emp-lambda --zip-file fileb://emp-lambda.zip
aws lambda update-function-code --function-name emp-lambda2 --zip-file fileb://emp-lambda.zip
```

Input config has the following format:
```json
{
  "partyInt": 1,
  "routerAddr": "tcp://184.72.21.66:6379",
  "circuit": "comparison256.txt",
  "encKey": "82290e51cae1aced3d03a01bbae34b4baccefa313c8cc340ad91771869464a4f"
}
```

One caveat is that the number of parties is hardcoded. It needs to be set during compile time so we could not pass its value during runtime. 


### Testing the code locally
The local test file is  `tests/test_agmpc.cpp`, first build the executables
```bash
cd build
cmake ..
make test_agmpc
```
Then, on two separate terminals, run the following two commands (the port number does not matter, it is just a placeholder):
```
./bin/test_agmpc 1 8080
./bin/test_agmpc 2 8080
```

### Local passcode demo

The repository now generates the required 256-bit equality circuit during the
CMake build. Build and run the complete local 3-party passcode comparison with:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
bash scripts/local_auth_demo.sh
```

The demo creates temporary TLS certificates and authenticated shares, starts
three local MPC parties, and prints one JSON result per party. A successful run
ends with `"auth_passcode_result":true` for all three parties.

The party-specific authentication programs accept one JSON payload as
`argv[1]`. `partyInt` is zero-based (`0`, `1`, `2` for 3PC), while `ipAddrs`
uses index `0` as a placeholder. The generated Delta is one 16-byte block and
the generated authenticated-share stream contains three 33032-byte party
records for a 256-bit input.
