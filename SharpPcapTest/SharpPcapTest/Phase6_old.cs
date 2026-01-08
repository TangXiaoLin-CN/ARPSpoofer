// using System.Runtime.InteropServices;
//
// namespace SharpPcapTest;
//
// // ● 第六阶段：LDN 协议状态机
// //
// // 既然你对这部分比较熟悉，我会侧重于整体架构和关键细节。
// //
// // ---
// // 1. LDN 协议概览
// //
// // ┌─────────────────────────────────────────────────────────────────┐
// // │                        LDN 通信架构                              │
// // │                                                                 │
// // │   Switch (客户端)              EdenLdnBridge (模拟主机)          │
// // │        │                              │                         │
// // │        │ ══════ UDP 11452 ══════════ │  LDN 协议（发现、连接）  │
// // │        │                              │                         │
// // │        │ ══════ TCP 11452 ══════════ │  LDN 协议（同步数据）    │
// // │        │                              │                         │
// // │        │ ══════ UDP 12345 ══════════ │  游戏数据（ProxyPacket） │
// // │        │                              │                         │
// // └─────────────────────────────────────────────────────────────────┘
// //
// // ---
//
// public class Phase6_old
// {
//     // 2. LDN 数据包类型
//     // 传输方式：
//     //
//     // | 包类型          | 传输协议 | 方向          |
//     // |-----------------|----------|---------------|
//     // | Scan            | UDP 广播 | 客户端 → 全网 |
//     // | ScanResponse    | UDP 单播 | 主机 → 客户端 |
//     // | Connect         | TCP      | 客户端 → 主机 |
//     // | ConnectResponse | TCP      | 主机 → 客户端 |
//     // | SyncNetwork     | TCP      | 主机 → 客户端 |
//     // | Disconnect      | TCP      | 双向          |
//     //
//     // ---
//
//     public enum LdnPacketType : byte
//     {
//         Scan = 0,               // 客户端广播：寻找游戏房间
//         ScanResponse = 1,       // 主机回复：这里有房间
//         Connect = 2,            // 客户端请求： 我要加入
//         ConnectResponse = 3,    // 主机回复： 欢迎加入 / 拒绝
//         Disconnect = 4,         // 断开连接
//         SyncNetwork = 5,        // 主机广播：同步网络状态
//         DisconnectClient = 6,   // 主机踢人
//     }
//     
//     
//     // 3. 完整的连接流程
//     //
//     //     时间线
//     // ─────────────────────────────────────────────────────────────────
//     //
//     // Switch                                    EdenLdnBridge
//     // │                                              │
//     // │  ════ UDP 广播 Scan ═══════════════════════►│
//     // │       "有没有游戏房间？"                      │
//     // │                                              │
//     // │  ◄═══ UDP 单播 ScanResponse ════════════════│
//     // │       "我这里有！NetworkInfo={...}"          │
//     // │                                              │
//     // │  ──── ARP Request ─────────────────────────►│
//     // │       "谁是 192.168.166.50？"                │
//     // │                                              │
//     // │  ◄─── ARP Reply ────────────────────────────│
//     // │       "我是，MAC=xx:xx:xx"                   │
//     // │                                              │
//     // │  ════ TCP SYN ════════════════════════════►│
//     // │       连接到 192.168.166.50:11452            │
//     // │                                              │
//     // │  ◄═══ TCP SYN-ACK ═════════════════════════│
//     // │                                              │
//     // │  ════ TCP ACK ════════════════════════════►│
//     // │       TCP 连接建立                           │
//     // │                                              │
//     // │  ════ LDN Connect ════════════════════════►│
//     // │       "我要加入，NodeInfo={...}"            │
//     // │                                              │
//     // │  ◄═══ LDN ConnectResponse ═════════════════│
//     // │       "欢迎加入！"                           │
//     // │                                              │
//     // │  ◄═══ LDN SyncNetwork ═════════════════════│
//     // │       "当前网络状态：NetworkInfo={...}"      │
//     // │                                              │
//     // │           游戏数据通过 UDP 12345 交换         │
//     // │                                              │
//     // ─────────────────────────────────────────────────────────────────
//     
//     // 4. 核心数据结构
//     // NetworkInfo (480 字节）
//
//     [StructLayout(LayoutKind.Sequential, Pack = 1)] // 这个属性是干什么的呢？ 
//     public struct NetworkInfo
//     {
//         // 网络 ID (16 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] // 这个属性是干什么的呢？
//         public byte[] NetworkId;
//         
//         // MAC 地址
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
//         public byte[] HostMac;
//         
//         // SSID （32 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
//         public byte[] Ssid;
//
//         public byte SsidLength;
//         public byte Channel;
//         public byte LinkLevel;
//         public byte NetworkType;
//         
//         // 安全配置 （16 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
//         public byte[] SecurityParameter;
//
//         public ushort SecurityType;
//
//         public byte AcceptPolicy;           // 0 = 接受所有， 1 = 黑名单， 2 = 白名单
//         public byte MaxParticipants;        // 最大参与者数量 （1-8）
//         public byte ParticipantCount;       // 当前参与者数量
//         
//         // 保留字段 （3 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 3)]
//         public byte[] Reserved;
//         
//         // 参与者信息 （8 个 NodeInfo)
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
//         public NodeInfo[] Participants;
//         
//         // 广告数据 （384 字节） - 游戏自定义数据
//         public ushort AdvertiseDataLength;
//         
//         // 保留字段2 （2 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 2)]
//         public byte[] Reserved2;
//         
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 384)]
//         public byte[] AdvertiseData;
//         
//         // 随机数 （8 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
//         public byte[] Random;
//     }
//     
//     // NodeInfo （68 字节）
//     [StructLayout(LayoutKind.Sequential, Pack = 1)]
//     public struct NodeInfo
//     {
//         public Ipv4Address Ip;          // 4 字节
//         
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
//         public byte[] Mac;
//
//         public byte NodeId;             // 节点 ID （0 = 主机， 1-7 = 客户端）
//         public byte IsConnected;        // 是否已连接
//         
//         // 用户名 （32 字节 UTF-8）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
//         public byte[] Username;
//         public byte UsernameLength;
//         
//         // 本地通信版本
//         public ushort LocalCommunicationVersion;
//         
//         // 保留字段 （21 字节）
//         [MarshalAs(UnmanagedType.ByValArray, SizeConst = 21)]
//         public byte[] Reserved;
//     }
//     
//     [StructLayout(LayoutKind.Sequential, Pack = 1)]
//     public struct Ipv4Address
//     {
//         public byte A;
//         public byte B;
//         public byte C;
//         public byte D;
//
//         public override string ToString() => $"{A}.{B}.{C}.{D}";
//     }
//     
//     // 5. LDN 状态机实现
//
//     public enum LdnState
//     {
//         Idle,       // 空闲
//         Scanning,   // 扫描中
//         Hosting,    // 作为主机
//         Connecting, // 连接中
//         Connected,  // 已连接
//     }
//
//     public class LdnStateMachine
//     {
//         private LdnState _state = LdnState.Idle;
//         private NetworkInfo _networkInfo;
//         private readonly Dictionary<byte, Phase5.TcpSession> _clients = new(); // NodeId -> TcpSession
//         
//         // 事件
//         public event Action<NodeInfo>? ClientConnected;
//         public event Action<byte>? ClientDisconnected;
//         public event Action<NetworkInfo>? NetworkUpdated;
//
//         /// <summary>
//         /// 作为主机开始托管
//         /// </summary>
//         /// <param name="networkInfo"></param>
//         public void OpenAccessPoint(NetworkInfo networkInfo)
//         {
//             _networkInfo = networkInfo;
//             _networkInfo.ParticipantCount = 1; // 主机自己
//             _networkInfo.Participants[0] = CreateHostNode();
//             _state = LdnState.Hosting;
//             
//             Console.WriteLine("[LDN] 接入点已开启，等待客户端连接");
//         }
//
//         /// <summary>
//         /// 处理 UDP Scan 请求
//         /// </summary>
//         /// <param name="srcIp"></param>
//         /// <param name="srcMac"></param>
//         /// <returns></returns>
//         public byte[]? HandleScan(byte[] srcIp, byte[] srcMac)
//         {
//             if (_state != LdnState.Hosting) return null;
//             
//             Console.WriteLine($"[LDN] 收到 Scan 请求，来自 {FormatIP(srcIp)}");
//             
//             // 构建 ScanResponse
//             return BuildScanResponse();
//         }
//
//         /// <summary>
//         /// 处理 TCP Connect 请求
//         /// </summary>
//         /// <param name="session"></param>
//         /// <param name="payload"></param>
//         /// <returns></returns>
//         public byte[]? HandleConnect(Phase5.TcpSession session, byte[] payload)
//         {
//             if (_state != LdnState.Hosting) return BuildConnectResponse(ConnectResult.Rejected);
//             
//             // 解析 NodeInfo
//             var nodeInfo = ParseNodeInfo(payload);
//             
//             // 检查是否还有空位
//             if (_networkInfo.ParticipantCount >= _networkInfo.MaxParticipants)
//             {
//                 Console.WriteLine("[LDN] 房间已满，拒绝连接");
//                 return BuildConnectResponse(ConnectResult.RoomFull);
//             }
//             
//             // 分配 NodeId
//             byte nodeId = _networkInfo.ParticipantCount;
//             nodeInfo.NodeId = nodeId;
//             nodeInfo.IsConnected = 1;
//             
//             // 添加到参与者列表
//             _networkInfo.Participants[nodeId] = nodeInfo;
//             _networkInfo.ParticipantCount++;
//             
//             // 保存会话
//             _clients[nodeId] = session;
//             
//             Console.WriteLine($"[LDN] 客户端已连接：NodeId = {nodeId}, IP = {nodeInfo.Ip}");
//             ClientConnected?.Invoke(nodeInfo);
//             
//             // 发送 ConnectResponse
//             return BuildConnectResponse(ConnectResult.Success);
//         }
//         
//         /// <summary>
//         /// 广播 SyncNetwork 给所有客户端
//         /// </summary>
//         public void BroadcastSyncNetwork()
//         {
//             if (_state != LdnState.Hosting) return;
//
//             var syncPacket = BuildSyncNetwork();
//
//             foreach (var (nodeId, session) in _clients)  
//             {
//                 if (session.State == Phase5.TcpState.Established)
//                 {
//                     // 通过 TCP 发送
//                     SendLdnPacket(session, LdnPacketType.SyncNetwork, syncPacket);
//                 }
//             }
//             
//             NetworkUpdated?.Invoke(_networkInfo);
//         }
//         
//         /// <summary>
//         /// 处理客户端断开
//         /// </summary>
//         /// <param name="nodeId"></param>
//         public void HandleDisconnect(byte nodeId)
//         {
//             if (!_clients.ContainsKey(nodeId)) return;
//
//             Console.WriteLine($"[LDN] 客户端已断开：NodeId = {nodeId}");
//             
//             // 从参与者列表移除
//             _networkInfo.Participants[nodeId] = default; // 这是什么写法？
//             _networkInfo.ParticipantCount--;
//             
//             // 移除会话
//             _clients.Remove(nodeId);
//             
//             ClientDisconnected?.Invoke(nodeId);
//             
//             // 广播更新后的网络状态
//             BroadcastSyncNetwork();
//         }
//         
//         #region 数据包构建
//
//         private byte[] BuildScanResponse()
//         {
//             // LDN 头（12 字节） + NetworkInfo (480 字节）
//             var data = new byte[12 + 480];
//             
//             // LDN 头
//             WriteLdnHeader(data, LdnPacketType.ScanResponse, 480);
//             
//             // NetworkInfo
//             var networkInfoBytes = StructToBytes(_networkInfo);
//             Array.Copy(networkInfoBytes, 0, data, 12, 480);
//
//             return data;
//         }
//
//         private byte[] BuildConnectResponse(ConnectResult result)
//         {
//             // LDN 头（12 字节） + ConnectResult (1 字节)
//             var data = new byte[12 + 1];
//             WriteLdnHeader(data, LdnPacketType.ConnectResponse, 1);
//             data[12] = (byte)result;
//             return data;
//         }
//         
//         private byte[] BuildSyncNetwork()
//         {
//             // LDN 头（12 字节） + NetworkInfo (480 字节)
//             var data = new byte[12 + 480];
//             WriteLdnHeader(data, LdnPacketType.SyncNetwork, 480);
//             
//             var networkInfoBytes = StructToBytes(_networkInfo);
//             Array.Copy(networkInfoBytes, 0, data, 12, 480);
//
//             return data;
//         }
//
//         private void WriteLdnHeader(byte[] data, LdnPacketType type, int length)
//         {
//             // Magic （小端序）
//             data[0] = 0x00;
//             data[1] = 0x14;
//             data[2] = 0x45;
//             data[3] = 0x01;
//             
//             // Type
//             data[4] = (byte)type;
//             
//             // Compressed
//             data[5] = 0;
//             
//             // Length （小端序）
//             data[6] = (byte)(length & 0xFF);
//             data[7] = (byte)(length >> 8);
//             
//             // DecompressLength （小端序）
//             data[8] = (byte)(length & 0xFF);
//             data[9] = (byte)(length >> 8);
//             
//             // Reserved
//             data[10] = 0;
//             data[11] = 0;
//         }
//         
//         #endregion
//     }
//
//     public enum ConnectResult : byte
//     {
//         Success = 0,
//         Rejected = 1,
//         RoomFull = 2
//     }
//     
//     // ---
//     // 6. 整体架构：各组件如何协作
//     //
//     // ┌─────────────────────────────────────────────────────────────────┐
//     // │                     你的程序整体架构                             │
//     // │                                                                 │
//     // │  ┌──────────────┐                                               │
//     // │  │  PcapManager │ ─── 捕获/发送原始数据包                        │
//     // │  └──────┬───────┘                                               │
//     // │         │                                                       │
//     // │         ▼                                                       │
//     // │  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐    │
//     // │  │ ArpSpoofer   │     │ UdpHandler   │     │ RawTcpServer │    │
//     // │  │              │     │              │     │              │    │
//     // │  │ 处理 ARP     │     │ 处理 UDP     │     │ 处理 TCP     │    │
//     // │  │ 欺骗请求     │     │ Scan 等      │     │ Connect 等   │    │
//     // │  └──────────────┘     └──────┬───────┘     └──────┬───────┘    │
//     // │                              │                    │             │
//     // │                              └────────┬───────────┘             │
//     // │                                       │                         │
//     // │                                       ▼                         │
//     // │                              ┌──────────────┐                   │
//     // │                              │LdnStateMachine│                   │
//     // │                              │              │                   │
//     // │                              │ 管理 LDN 状态│                   │
//     // │                              │ 管理客户端   │                   │
//     // │                              └──────────────┘                   │
//     // │                                                                 │
//     // └─────────────────────────────────────────────────────────────────┘
//     // ---
//     
//     
//     // 7. 完整的数据包处理流程
//     public class SwitchLanPlayCore
//     {
//         private readonly PcapManager _pcap;
//         private readonly Phase4.ArpSpoofer _arpSpoofer;
//         private readonly Phase5.RawTcpServer _tcpServer;
//         private readonly LdnStateMachine _ldnStateMachine;
//
//         private readonly byte[] _myMac;
//         private readonly byte[] _fakeIp; // 冒充的 Eden IP
//
//         public void OnPacketArrival(byte[] data)
//         {
//             var eth = Phase2.EthernetFrame.Parse(data);
//             if (eth == null) return;
//             
//             // ARP 处理
//             if (eth.EtherType == 0x0806)
//             {
//                 _arpSpoofer.HandleArp(eth.Payload);
//                 return;
//             }
//             
//             // IPv4 处理
//             if (!eth.IsIPv4) return;
//
//             var ip = Phase2.IPv4Header.Parse(eth.Payload);
//             if (ip == null) return;
//             
//             // 检查目标 IP 是否是我们冒充的
//             if (!ip.DestinationIP.SequenceEqual(_fakeIp)) return;
//
//             if (ip.IsUDP)
//             {
//                 var udp = Phase2.UdpHeader.Parse(ip.Payload);
//                 if (udp == null) return;
//
//                 if (udp.DestinationPort == 11452)
//                 {
//                     // LDN UDP 包 （Scan）
//                     HandleLdnUdp(eth, ip, udp);
//                 }
//                 else if (udp.DestinationPort == 12345)
//                 {
//                     // 游戏数据
//                     HandleGameData(eth, ip, udp);
//                 }
//             }
//             else if (ip.IsTCP)
//             {
//                 // TCP 包 （Connect，SyncNetwork 等）
//                 _tcpServer.OnPacketArrival(data);
//             }
//         }
//
//         private void HandleLdnUdp(Phase2.EthernetFrame eth, Phase2.IPv4Header ip, Phase2.UdpHeader udp)
//         {
//             var ldn = Phase2.LdnHeader.Parse(udp.Payload);
//             if (ldn == null || !ldn.IsValid) return;
//
//             switch (ldn.Type)
//             {
//                 case Phase2.LdnPacketType.Scan:
//                     var response = _ldnStateMachine.HandleScan(ip.SourceIP, eth.SourceMac);
//                     if (response != null)
//                     {
//                         // 通过 UDP 回复 ScanResponse
//                         SendUdpPacket(eth.SourceMac, ip.SourceIP, udp.SourcePort, response);
//                     }
//                     break;
//             }
//         }
//     }
// }
//
//   // ---
//   // 8. 学习要点总结
//   //
//   // | 要点        | 说明                                                 |
//   // |-------------|------------------------------------------------------|
//   // | UDP vs TCP  | Scan/ScanResponse 用 UDP，Connect/SyncNetwork 用 TCP |
//   // | NetworkInfo | 核心数据结构，包含房间和所有参与者信息               |
//   // | NodeId      | 主机=0，客户端=1-7                                   |
//   // | SyncNetwork | 每当网络状态变化时广播给所有客户端                   |
//   // | 字节序      | LDN 协议使用小端序                                   |
//   //
//   // ---
//   // 恭喜！所有阶段完成！ 🎉
//   //
//   // ┌─────────────────────────────────────────────────────────────────┐
//   // │                      学习阶段总结                                │
//   // │                                                                 │
//   // │  ✅ 第一阶段：数据包捕获 (SharpPcap)                            │
//   // │  ✅ 第二阶段：协议解析 (以太网/IP/UDP/TCP/LDN)                   │
//   // │  ✅ 第三阶段：数据包构建与发送                                   │
//   // │  ✅ 第四阶段：ARP 欺骗                                          │
//   // │  ✅ 第五阶段：TCP 会话管理                                       │
//   // │  ✅ 第六阶段：LDN 协议状态机                                     │
//   // │                                                                 │
//   // │  现在你已经掌握了从零实现 switch-lan-play 的所有核心知识！       │
//   // └─────────────────────────────────────────────────────────────────┘
//   //
//   // 有什么问题或者需要深入探讨的地方，随时问！