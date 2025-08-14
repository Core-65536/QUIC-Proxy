#### 1. 主函数，客户端启动

    1. 设置参数，引入配置，创建客户端示例（客户端类`CoreXClient`），启动客户端

```
class CoreXClient
	1. 设置QUIC连接配置，连接Core-X服务器
		1.1 等待认证完成(CoreXClientProtocol.authenticate())
		1.2 等待连接就绪的event(connection_ready)
	2. 已连接Core-X服务器，启动SOCKS5代理服务
		2.1 创建Socket套接字，监听预设地址&端口
		2.2 循环接受SOCKS5客户端连接，创建异步处理任务
			2.2.2 goto SOCKS5Handler.handle()
```

    2. Core-X服务器连接就绪，SOCKS5代理服务器启动，开始接收客户端连接

```
class SOCKS5Handler
	1. handle() 处理SOCKS5连接
		1.1 接收握手包，进行握手（不需要认证）
		1.2 接收连接请求，解析请求类型（IPv6/IPv6/Domain + Port）
	2. 分别对TCP/UDP请求进行相应处理
		2.1 TCP:
			2.1.1 创建Core-X代理流 (goto CoreXClientProtocol.create_proxy_stream())
			2.1.2 设置流数据处理器 (self._handle_server_data())
			2.1.3 等待服务器对本次请求的连接确认，如果成功向SOCKS5客户端发送成功响应(_send_response())
		2.2 设置TCP流数据处理器(_handle_server_data())：
			2.2.1 如果状态未set，校验连接是否成功，如果成功转发数据给客户端(_send_data_to_client())
			2.2.2 如果状态已set，直接转发(_send_data_to_client())
			2.2.3 如果服务器关闭传输流，首先通告其他任务“服务器已关闭”
			2.2.4 如果本地Socket还开着，进入TCP-CLOSE-WAIT状态
			2.2.5 异常处理(ConnectionRST、server_stream_closed_event.set()导致任务被取消)
		2.3 UDP ASSOCIATE:
			2.3.1 创建UDP Socket并监听随机端口
			2.3.2 创建UDP的Core-X代理流(goto CoreXClientProtocol.create_proxy_stream())
			2.3.3 设置流数据处理器(self._handle_udp_server_data())
			2.3.4 向SOCKS5客户端发送成功响应，告知UDP关联成功(_send_response())
			2.3.5 继续监听并转发UDP数据(SOCKS5 TCP/UDP 区别之一)
		2.4 转发UDP数据到Core-X服务器
			2.4.1 跟踪最后一次收到数据时间，如果超过5分钟则释放资源
			2.4.2 从SOCKS5客户端接收UDP数据
			2.4.3 记录客户端地址用以回复
			2.4.4 转发数据部分到Core-X服务器
			2.4.5 错误处理部分
		2.5 设置UDP流数据处理器(_handle_udp_server_data())
			2.5.1 如果建立状态未set，在收到确认后set状态
			2.5.2 如果状态已经set并且UDP Socket和客户端地址可用，转发数据回到SOCKS5客户端
			2.5.3 如果流关闭，直接通告“服务器已关闭”
		2.6 发送SOCKS5响应(_send_response())
			2.6.1 特殊处理：通过判断udp_port非零与否判断请求类型，从而保证正确返回port
		2.7 转发TCP数据到SOCKS5客户端
			2.7.1 循环分块待发送数据
			2.7.2 异步发送数据块(添加小延迟流控)
	3. 启动和Core-X客户端的双向数据转发
		3.1 启动数据转发协调器(_start_forwarding())
			3.1.1 创建两个并发任务：等待服务器关闭流的信号&处理客户端到服务器的数据流
			3.1.2 如果任意一个结束，清理未完成任务(保证了任一方向数据流结束就结束整个转发过程)
		3.2 上行数据转发器(_forward_client_to_server())
			3.2.1 设置大缓冲区和3次的空读计数
			3.2.2 循环从SOCKS5客户端异步读取请求数据，如果三次空读则认为客户端关闭了发送
			3.2.3 确认目标地址已设置后直接向Core-X服务器发送数据块(CoreXClientProtocol.send_stream_data())
			3.2.4 确保无论如何退出都要关闭QUIC流
	4. 清理资源
		4.1 公告流关闭事件，使所有等待此事件的任务停止等待
		4.2 向服务器发送流关闭信号，释放服务器端资源
		4.3 关闭和SOCKS5客户端的Socket，清理结束
```

```
class CoreXClientProtocol
	1. 连接到Core-X服务器(调用库函数connect())
	2. 等待服务器认证(authenticate())
		2.1 获取一个流ID用以发送认证数据报
		2.2 二进制化UUID作为认证数据，注册认证流的处理函数(handle_auth_response())
		2.3 通过流发送认证数据
	3. 设置认证流的处理函数(handle_auth_response())
		3.1 如果数据长度为1且值为0x00则标记认证成功，并触发connection_ready的事件
		3.2 处理认证失败环节
	4. 向指定流发送数据(send_stream_data())
		4.1 调用库函数直接发送
	5. 定义QUIC协议事件入口点(quic_event_received())
		5.1 收到流数据 -> 转给流数据处理器(_handle_stream_data_received())
		5.2 连接终止 -> 清理连接状态
	6. 流数据处理器(_handle_stream_data_received())
		6.1 将接收到的流数据路由到对应的处理器，实现异步处理
		6.2 通过set_stream_handeler()设置
	7. 代理流创建器(create_proxy_stream)
		7.1 如果已经认证，从参数构建协议请求头(TCP/UDP, 目标地址&端口)
		7.2 获取新流ID并发送请求，返回流ID供后续使用
	8. 协议头构建器(_build_request_header)
		8.1 按照Core-X协议规范构建标准化请求头
			[命令][地址类型][地址数据][端口][填充长度]
  			1字节 1字节     变长      2字节 1字节
	9. 关闭流函数
		9.1 发送流结束信号，释放QUIC流资源
		9.2 移除流ID对应的数据处理函数
```

#### 2. 常量解释

##### Core-X 协议常量

```
COREX_VERSION = "core-x/1"  # Core-X协议版本1.0
COMMAND_TCP = 0x01  # TCP代理命令
COMMAND_UDP = 0x02  # UDP代理命令
ADDR_TYPE_IPV4 = 0x01    # IPv4地址 (4字节)
ADDR_TYPE_DOMAIN = 0x03  # 域名地址 (长度+字符串)
ADDR_TYPE_IPV6 = 0x04    # IPv6地址 (16字节)
```

##### SOCKS5协议常量

```
SOCKS5_VERSION = 0x05        # SOCKS5协议版本
SOCKS5_CMD_CONNECT = 0x01    # TCP连接命令
SOCKS5_CMD_UDP_ASSOCIATE = 0x03  # UDP关联命令
SOCKS5_REP_SUCCESS = 0x00                        # 成功
SOCKS5_REP_GENERAL_FAILURE = 0x01               # 一般错误
SOCKS5_REP_CONNECTION_NOT_ALLOWED = 0x02        # 连接不被允许
SOCKS5_REP_NETWORK_UNREACHABLE = 0x03           # 网络不可达
SOCKS5_REP_HOST_UNREACHABLE = 0x04              # 主机不可达
SOCKS5_REP_CONNECTION_REFUSED = 0x05            # 连接被拒绝
SOCKS5_REP_TTL_EXPIRED = 0x06                   # TTL过期
SOCKS5_REP_COMMAND_NOT_SUPPORTED = 0x07         # 命令不支持
SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08    # 地址类型不支持
```
