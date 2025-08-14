#### 1. 主函数启动

    1.1 加载`UUID` 列表，启动 `CoreXServer` 类

```
class CoreXServer
	1.1 设置QUIC服务器参数，加载TLS证书
	1.2 定义一个工厂函数，为每个连接创建CoreXserverProtocol实例
	1.3 启动QUIC服务器，监听指定地址及端口
```

    1.2 启动CoreXServerProtocol实例

```
	class CoreXServerProtocol
	1.1 在初始化时设置所有有效的UUID
	1.2 QUIC事件路由器
		1.2.1 对于协议握手环节，调用_handle_protocol_negotiated()
		1.2.2 对于流数据接收环节，调用_handle_stream_data_received()
		1.2.3 对于流重置事件，调用_handle_stream_reset()
	1.3 处理协议握手环节
		1.3.1 可以通过校验协议是否正确进行伪装，待后续开发 //TODO
	1.4 处理流数据接收环节
		1.4.1 如果是一个新建立的流，通过区分头部特征来区分是认证流还是代理请求
			1.4.1.1 如果数据包不似代理请求，认为是认证包
		1.4.2 如果认为是认证流，或者当前尚未认证，则处理认证(_handle_authenication())
		1.4.3 否则视为代理请求(_handle_new_proxy_request())
		1.4.4 如果流ID已存在，直接转发(_handle_data_forwarding())
	1.5 处理流重置事件
		1.5.0 注：每个QUIC流关联着一个Socket连接
		1.5.1 在流ID存在的情况下，从活跃流中移除当前流
		1.5.2 关闭通向目标服务器的Socket连接(如果TCP异步关闭，如果UDP同步关闭)
		1.5.3 标记流已关闭
	1.6 处理客户端认证请求(_handle_authentication())
		1.6.1 首先检查UUID合法性
		1.6.2 如果UUID合法且有效，将此UUID添加到已认证列表中持久化记录
		1.6.3 发送成功响应，如果认证包后附带数据则捎带处理
	1.7 处理新代理请求(_handle_new_proxy_request())
		1.7.1 如果未认证，抛出异常并关闭流
		1.7.2 解析请求头(_parse_request_header())
		      格式：[CMD(1)][ATYP(1)][DST.ADDR(Var)][DST.PORT(2)][PADDING_LEN(1)]
		1.7.3 获取UUID(优先使用传入的，否则使用第一个已认证用户)
		1.7.4 提取请求初始数据
		1.7.5 异步建立与请求目标服务器的连接(_establish_target_connection())
		1.7.6 处理流结束标志
	1.8 解析请求头(_parse_request_header())
		1.8.1 判断CMD，并且判断ATYP类型
		1.8.2 针对IPv4 IPv6 Domain设计不同处理方式
		1.8.3 返回解析结果
	1.9 建立与请求目标服务器的连接(_establish_target_connection())
		1.9.1 对于TCP请求
			1.9.1.1 定义读者写者，调用asyncio.open_connection()建立TCP连接
			1.9.1.2 如果失败则关闭流
			1.9.1.3 设置目标连接对象为writer，并且启动一个并发的，从目标服务器转发数据回来的任务(_forward_from_target_tcp_optimized())
			1.9.1.4 发送连接成功响应(0x00)
			1.9.1.5 如果有初始数据，调用writer直接发送
		1.9.2 对于UDP请求
			1.9.2.1 创建一个Socket连接到目标服务器，利用同一个Socket连接读写
			1.9.2.2 启动一个并发的，从目标服务器接收数据并转发回客户端的任务(_forward_from_target_udp())
			1.9.2.3 发送连接成功响应(0x00)
			1.9.2.4 如果有初始数据，调用sock_sendto直接发送
		1.9.3 如果发生错误即关闭流
	1.10 从目标服务器转发TCP数据到Core-X客户端(_forward_from_target_tcp_optimized())
		1.10.1 循环从reader中读取缓冲区大小的数据
		1.10.2 如果连接关闭，wait_for()会返回空，此时退出循环
		1.10.3 循环向QUIC流发送小于等于发送块大小的数据,并设置3次重试计数器预防死连接
		1.10.4 如果TCP连接超时，重试计数器减一，当计数器到零时认为是死连接并断开
		1.10.5 最终关闭两个流，清理资源(_close_stream()关闭QUIC流)
	1.11 安全关闭流函数(_close_stream())
		1.11.1 在检查后将要关闭的流添加入已关闭流列表中，防止重复关闭
		1.11.2 在错误重置时，立即终止流，并发送错误码
		1.11.3 在正常结束时，发送空数据包 + FIN标志，正常结束流
		1.11.4 清理流记录，异步或同步地关闭目标连接
	1.12 错误重置的情况(error_code is not None)
		1.12.1 认证失败
		1.12.2 协议格式错误
		1.12.3 不支持的地址类型
		1.12.4 其他异常
	1.13 从目标UDP服务器接收数据并转发回Core-X客户端(_forward_from_target_udp())
		1.13.1 只要流还在活跃状态下，循环转发
		1.13.2 异步从目标服务器接收UDP数据
		1.13.3 封装为SOCKS5数据包并直接转发回Core-X客户端(_build_socks5_udp_packet())
	1.14 构建SOCKS5 UDP回复包(_build_socks5_udp_packet())
	     格式：[INIT(3)][ATYP(1)][ADDR(Var)][PORT(2)][DATA(Var)]
	1.15 处理已建立连接的数据转发(_handle_data_forwarding())
		1.15.1 检查流是否活跃，并确认到目标服务器的连接是否已经建立
		1.15.2 对于TCP数据，向writer写入event.data，并异步地确认写入地数据被完全发送(_drain_target_socket_async())
		1.15.3 当Core-X客户端关闭到Core-X服务器的TCP写入时，同步操作到目标服务器
		1.15.4 对于UDP数据，创建异步任务发送数据(_send_udp_to_target())
	1.16 异步确认写入的数据被完全发送(_drain_target_socket_async())
		1.16.1 三次重试，在检查有效性后调用drain()等待套接字缓冲区中的数据完全发送完毕
		1.16.2 如果失败等待10ms后重试
	1.17 异步发送UDP数据到目标服务器(_send_udp_to_target())
		1.17.1 首先解析Core-X客户端发来的SOCKS5 UDP请求头(_parse_socks5_udp_packet())
		1.17.2 向目标地址发送载荷，并等待完成
	1.18 解析SOCKS UDP数据包并提取目标地址和实际数据(_parse_socks5_udp_packet())
	     格式：[RSV(2)][FRAG(1)][ATYP(1)][DST.ADDR(Var)][DST.PORT(2)][DATA(Var)]

		 
```

```
class AuthenticatedStream 对每个成功建立的代理连接都创建一个此示例
	1.1 存储关联的UUID
	1.2 QUIC流ID
	1.3 连接到目标服务器的对象(writer or socket)
	1.4 目标服务器地址
	1.5 当前代理命令
```

    1.3 核心常量

```
COREX_VERSION = "core-x/1"  # 协议版本，用于 ALPN 协商
COMMAND_TCP = 0x01  # 代理命令：TCP
COMMAND_UDP = 0x02  # 代理命令：UDP
ADDR_TYPE_IPV4 = 0x01  # 地址类型：IPv4
ADDR_TYPE_DOMAIN = 0x03  # 地址类型：域名
ADDR_TYPE_IPV6 = 0x04  # 地址类型：IPv6

# --- Core-X 自定义错误代码 ---
COREX_AUTH_FAILED = 0xC001  # 认证失败
COREX_INVALID_COMMAND = 0xC002  # 无效命令或请求格式错误
COREX_UNSUPPORTED_ADDR_TYPE = 0xC003  # 不支持的地址类型
```
