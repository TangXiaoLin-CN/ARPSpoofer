using System.Runtime.InteropServices;
using System.Text;
using K4os.Compression.LZ4;

namespace SharpPcapTest;

// ● 好的！让我给你更全面的 LDN 协议学习内容。
//
//   ---
//   第六阶段：LDN 协议状态机（完整版）
//
//   ---
//   1. LDN 协议分层
//
//   ┌─────────────────────────────────────────────────────────────────┐
//   │                        LDN 协议栈                                │
//   ├─────────────────────────────────────────────────────────────────┤
//   │ 应用层      │  游戏数据 (AdvertiseData, 游戏自定义内容)          │
//   ├─────────────────────────────────────────────────────────────────┤
//   │ LDN 层      │  Scan / ScanResponse / Connect / SyncNetwork      │
//   ├─────────────────────────────────────────────────────────────────┤
//   │ 传输层      │  UDP 11452 (发现) / TCP 11452 (会话) / UDP 12345  │
//   ├─────────────────────────────────────────────────────────────────┤
//   │ 网络层      │  IPv4                                             │
//   ├─────────────────────────────────────────────────────────────────┤
//   │ 链路层      │  以太网 + ARP 欺骗                                 │
//   └─────────────────────────────────────────────────────────────────┘
//
//   ---


public class Phase6
{
    //   2. LDN 头部详解（12 字节）
    //
    //    0                   1                   2                   3
    //    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    //   ├─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┤
    //   │                     Magic = 0x11451400 (小端序)                 │
    //   ├───────────────────────────────────────────────────────────────┤
    //   │      Type     │   Compressed  │         Length (小端序)        │
    //   ├───────────────────────────────────────────────────────────────┤
    //   │      DecompressLength (小端序)│         Reserved              │
    //   └───────────────────────────────────────────────────────────────┘

    public class LdnHeader
    {
        public const uint MAGIC = 0x11451400;
        public const int HEADER_SIZE = 12;
        
        public uint Magic { get; set; }
        public Phase2.LdnPacketType Type { get; set; }
        public bool IsCompressed { get; set; }
        public ushort Length { get; set; }              // 压缩后的长度 （或原始长度）
        public ushort DecompressLength { get; set; }    // 解压后的长度
        public byte[] Payload { get; set; } = [];
        
        public static LdnHeader? Parse(byte[] data)
        {
            if (data.Length < HEADER_SIZE) return null;

            var header = new LdnHeader()
            {
                // 小端序读取
                Magic = BitConverter.ToUInt32(data, 0),
                Type = (Phase2.LdnPacketType)data[4],
                IsCompressed = data[5] == 1,
                Length = BitConverter.ToUInt16(data, 6),
                DecompressLength = BitConverter.ToUInt16(data, 8)
            };
            
            if (header.Magic != MAGIC) return null;
            
            // 提取 payload
            if (data.Length > HEADER_SIZE)
            {
                int payloadLen = Math.Min(header.Length, data.Length - HEADER_SIZE);
                header.Payload = new byte[payloadLen];
                Array.Copy(data, HEADER_SIZE, header.Payload, 0, payloadLen);
                
                // 如果压缩了， 解压
                if (header.IsCompressed && header.Payload.Length > 0)
                {
                    header.Payload = Lz4Decompress(header.Payload, header.DecompressLength);
                }
            }

            return header;
        }

        public byte[] ToBytes(byte[] payload, bool compress = false)
        {
            byte[] finalPayload = payload;
            ushort decompressLen = (ushort)payload.Length;

            if (compress && payload.Length > 0)
            {
                finalPayload = Lz4Compress(payload);
            }

            var data = new byte[HEADER_SIZE + finalPayload.Length];
            
            // Magic （小端序）
            BitConverter.GetBytes(MAGIC).CopyTo(data, 0);
            
            // Type
            data[4] = (byte)Type;
            
            // Compressed
            data[5] = compress ? (byte)1 : (byte)0;
            
            // Length （小端序）
            BitConverter.GetBytes((ushort)finalPayload.Length).CopyTo(data, 6);
            
            // DecompressLength
            BitConverter.GetBytes(decompressLen).CopyTo(data, 8);
            
            // Reserved
            data[10] = 0;
            data[11] = 0;
            
            // Payload
            finalPayload.CopyTo(data, HEADER_SIZE);
            
            return data;
        }
        
        // LZ4 压缩 / 解压 （使用 K4os.Compression.LZ4 库）
        private static byte[] Lz4Compress(byte[] data)
        {
            return LZ4Pickler.Pickle(data);
        }
        
        private static byte[] Lz4Decompress(byte[] data, ushort decompressLen)
        {
            return LZ4Pickler.Unpickle(data);
        }
    }
    
    // ---
    // 3. 各数据包类型详解
    //
    // 3.1 Scan（扫描请求）
    // 方向：客户端 → 广播 (UDP)
    // 用途：Switch 寻找可用的游戏房间
    // 内容：只有 LDN 头，没有 payload

    public class ScanPacket
    {
        // Scan 包没有 payload, 只有 LDN 头
        public static byte[] Build()
        {
            var header = new LdnHeader(){ Type = Phase2.LdnPacketType.Scan};
            
            return header.ToBytes(Array.Empty<byte>());
        }
    }
    
    // 3.2 ScanResponse（扫描响应）
    // 方向：主机 → 客户端 (UDP 单播)
    // 用途：告诉客户端 "这里有房间"
    // 内容：NetworkInfo (480 字节)

    public class ScanResponsePacket
    {
        public NetworkInfo NetworkInfo { get; set; }

        public static ScanResponsePacket Parse(byte[] payload)
        {
            return new ScanResponsePacket()
            {
                NetworkInfo = StructHelper.BytesToStruct<NetworkInfo>(payload)
            };
        }

        public byte[] Build()
        {
            var header = new LdnHeader() { Type = Phase2.LdnPacketType.ScanResponse };
            var payload = StructHelper.StructToBytes(NetworkInfo);
            return header.ToBytes(payload, false); // ScanResponse 不通常不压缩
        }
    }
    
    // 3.3 Connect（连接请求）
    // 方向：客户端 → 主机 (TCP)
    // 用途：请求加入房间
    // 内容：ConnectRequest 结构

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ConnectRequest
    {
        public uint SecurityMode;
        
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] ClientMac;
        public IPv4Address ClientIp;
        public NodeInfo NodeInfo;
        
        // 安全数据（如果 SecurityMode != 0)
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] SecurityData;
    }

    public class ConnectPacket
    {
        public ConnectRequest Request { get; set; }
        
        public static ConnectPacket Parse(byte[] payload)
        {
            return new ConnectPacket()
            {
                Request = StructHelper.BytesToStruct<ConnectRequest>(payload)
            };
        }
        
        public byte[] Build()
        {
            var header = new LdnHeader() { Type = Phase2.LdnPacketType.Connect };
            var payload = StructHelper.StructToBytes(Request);
            return header.ToBytes(payload);
        }
    }
    
    // 3.4 ConnectResponse（连接响应）
    // 方向：主机 → 客户端 (TCP)
    // 用途：告知连接结果
    // 内容：ConnectResponse 结构

    public enum ConnectResult : byte
    {
        Success = 0,
        ConnectionFailed = 1,
        InvalidNetworkId = 2,
        InvalidPassword = 3,
        RejectedByUser = 4,
        RoomFull = 5,
        NodeCountLimitReached = 6,
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ConnectResponseData
    {
        public ConnectResult Result;    // 连接结果
        public byte NodeId;             // 分配给客户端的 NodeId

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 2)]
        public byte[] Reserved;
    }
    
    public class ConnectResponsePacket
    {
        public ConnectResponseData Response { get; set; }
        
        public byte[] Build()
        {
            var header = new LdnHeader() { Type = Phase2.LdnPacketType.ConnectResponse };
            var payload = StructHelper.StructToBytes(Response);
            return header.ToBytes(payload);
        }
    }
    
    // 3.5 SyncNetwork（同步网络）
    // 方向：主机 → 所有客户端 (TCP)
    // 用途：同步当前网络状态
    //     内容：NetworkInfo (480 字节)
    // 触发时机：
    // - 新客户端加入后
    // - 客户端断开后
    // - 网络状态变化时

    public class SyncNetworkPacket
    {
        public NetworkInfo NetworkInfo { get; set; }

        public static SyncNetworkPacket Parse(byte[] payload)
        {
            // SyncNetwork 通常会被压缩
            return new SyncNetworkPacket
            {
                NetworkInfo = StructHelper.BytesToStruct<NetworkInfo>(payload)
            };
        }

        public byte[] Build(bool compress = true)
        {
            var header = new LdnHeader{ Type = Phase2.LdnPacketType.SyncNetwork };
            var payload = StructHelper.StructToBytes(NetworkInfo);
            return header.ToBytes(payload, compress);
        }
    }
    
    // 3.6 Disconnect（断开连接）
    //
    // 方向：双向 (TCP)
    // 用途：主动断开连接
    // 内容：DisconnectReason

    public enum DisconnectReason : uint
    {
        Node = 0,
        UserRequest = 1,
        MemberLeft = 2,
        NetworkDestroyed = 3,
        NetworkFailed = 4,
        GameFinished = 5,
    }

    public class DisconnectPacket
    {
        public DisconnectReason Reason { get; set; }
        
        public byte[] Build()
        {
            var header = new LdnHeader() { Type = Phase2.LdnPacketType.Disconnect };
            var payload = BitConverter.GetBytes((uint)Reason);
            return header.ToBytes(payload);
        }
    }
    
    // ---
    // 4. 核心数据结构完整定义
    //
    // NetworkInfo（480 字节）
    
    [StructLayout(LayoutKind.Sequential, Pack = 1, Size = 480)]
    public struct NetworkInfo
    { 
        // 网络 ID - 用于唯一标识网络 （16 字节）
        // 格式：Intent + 随机数据
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] NetworkId;
        
        // 主机 MAC 地址 （6 字节）
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] HostMac;
        
        // 无线网络 SSID (34 字节）
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 34)]
        public Ssid Ssid;
        
        // 无线配置
        public byte Channel;        // Wifi 信道
        public byte LinkLevel;      // Wifi 连接强度
        public byte NetworkType;    // 网络类型，0 = None, 1 = General, 2 = Ldn

        public byte Padding1;
        
        // 安全配置 （18 字节）
        public SecurityConfig Security;
        
        // 参与者配置
        public byte AccepPolicy;        // 0 = AcceptAll, 1 = Blacklist, 2 = Whitelist
        public byte MaxParticipants;    // 最大参与者数 （1 - 8）
        public byte ParticipantCount;   // 当前参与者数

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 3)]
        public byte[] Padding2;
        
        // 参与者列表 - 8 个 NetInfo （544 字节）
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public NodeInfo[] Participants;
        
        // 广告数据 （游戏自定义数据）
        public ushort AdvertiseDataLength;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 2)]
        public byte[] Padding3;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst =  = 384)]
        public byte[] AdvertiseData;
        
        // 随机数 （8 字节）
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] Random;
        
        // 辅助方法
        public static NetworkInfo Create(byte maxParticipants = 8)
        {
            var info = new NetworkInfo
            {
                NetworkId = new byte[6],
                HostMac = new byte[6],
                Ssid = new Ssid(),
                MaxParticipants = maxParticipants,
                ParticipantCount = 0,
                Participants = new NodeInfo[8],
                Padding3 = new byte[2],
                AdvertiseData = new byte[384],
                Random = new byte[8]
            };

            // 生成随机 NetworkId
            new Random().NextBytes(info.NetworkId);
            new Random().NextBytes(info.Random);
            
            // 初始化参与者数组
            for (var i = 0; i < info.Participants.Length; i++)
            {
                info.Participants[i] = new NodeInfo();
            }

            return info;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1, Size = 34)]
    public struct Ssid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Name;
        public byte Length;
        public byte Padding;
    }

    public struct SecurityConfig
    {
        public ushort SecurityType;         // 0 = None, 1 = 需要密码
        
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] SecurityParameter;
    }
    
    // NodeInfo （68 字节）
    
    [StructLayout(LayoutKind.Sequential, Pack = 1, Size = 68)]
    public struct NodeInfo
    {
        public IPv4Address Ip;          // 节点 IP 地址 （4 字节）

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Mac;              // 节点 MAC 地址

        public byte NodeId;             // 节点 ID （0 = 主机， 1 - 7 = 客户端）
        public byte IsConnected;        // 节点是否已连接 （ 0 / 1）
        
        // 用户名 （UTF-8, 最大 32 字节）
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] UserName;

        public byte UserNameLength;
        
        // 本地通信版本
        public ushort LocalCommunicationVersion;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 21)]
        public byte[] Reserved;

        public static NodeInfo Create(IPv4Address ip, byte[] mac, byte nodeId, string userName)
        {
            var node = new NodeInfo
            {
                Ip = ip,
                Mac = mac ?? new byte[6],
                NodeId = nodeId,
                IsConnected = 1,
                UserName = new byte[32],
                LocalCommunicationVersion = 0,
                Reserved = new byte[21]
            };
            
            // 设置用户名
            var nameBytes = Encoding.UTF8.GetBytes(userName);
            var copyLen = Math.Min(nameBytes.Length, 32);
            Array.Copy(nameBytes, node.UserName, copyLen);
            node.UserNameLength = (byte)copyLen;
            
            return node;
        }

        public string GetUserName()
        {
            if (UserName == null || UserNameLength == 0) return "";
            return Encoding.UTF8.GetString(UserName, 0, UserNameLength);
        }
    }
    
    public struct IPv4Address(byte a, byte b, byte c, byte d)
    {
        public byte A = a, B = b, C = c, D = d;

        public IPv4Address(byte[] bytes) : this(bytes[0], bytes[1], bytes[2], bytes[3]) { }
        
        public byte[] ToBytes() => new byte[] { A, B, C, D };
        public override string ToString() => $"{A}.{B}.{C}.{D}";
        public bool IsEmpty => A == 0 && B == 0 && C == 0 && D == 0;
    }
    
    // 5. 完整的状态机实现

    public enum LdnHostState
    {
        Idle,           // 空闲
        AccessPoint,    // 作为接入点 （等待客户端）
        Active,         // 有客户端连接
    }

    public class LdnHost
    {
        private LdnHostState _state = LdnHostState.Idle;
        private NetworkInfo _networkInfo;
        private readonly Dictionary<byte, ClientSession> _clients = new();
        
        // 配置
        private readonly byte[] _hostMac;
        private readonly IPv4Address _hostIp;
        
        // 回调
        public Action<byte[], ushort, byte[]>? SendUdpPacket;       // （目标IP, 目标端口, 数据）
        public Action<ClientSession, byte[]>? SendTcpPacket;        // （会话, 数据）
        
        // 事件
        public Action<ClientSession>? OnClientConnected;
        public Action<ClientSession>? OnClientDisconnected;

        public LdnHost(byte[] hostMac, IPv4Address hostIp)
        {
            _hostMac = hostMac;
            _hostIp = hostIp;
        }

        /// <summary>
        /// 开启接入点
        /// </summary>
        /// <param name="maxParticipants"></param>
        /// <param name="advertiseData"></param>
        public void OpenAccessPoint(byte maxParticipants = 8, byte[]? advertiseData = null)
        {
            _networkInfo = NetworkInfo.Create(maxParticipants);
            
            // 设置主机信息
            Array.Copy(_hostMac, _networkInfo.HostMac, 6);
            
            // 主机作为第一个参与者
            _networkInfo.Participants[0] = NodeInfo.Create(_hostIp, _hostMac, 0, "Host");
            _networkInfo.ParticipantCount = 1;
            
            // 设置广告数据
            if (advertiseData != null && advertiseData.Length > 0)
            {
                var copyLen = Math.Min(advertiseData.Length, 384);
                Array.Copy(advertiseData, _networkInfo.AdvertiseData, copyLen);
                _networkInfo.AdvertiseDataLength = (ushort)copyLen;
            }

            _state = LdnHostState.AccessPoint;
            Console.WriteLine("[LDN Host] 接入点已开启");
        }

        /// <summary>
        /// 关闭接入点
        /// </summary>
        public void CloseAccessPoint()
        {
            // 断开所有客户端
            foreach (var client in _clients.Values.ToList())
            {
                DisconnectClient(client.NodeId, DisconnectReason.NetworkDestroyed);
            }
            
            _clients.Clear();
            _state = LdnHostState.Idle;
            Console.WriteLine("[LDN Host] 接入点已关闭");
        }
        
        /// <summary>
        /// 处理 UDP Scan 请求
        /// </summary>
        /// <param name="srcIp"></param>
        /// <param name="srcPort"></param>
        public void HandleScan(byte[] srcIp, ushort srcPort)
        {
            if (_state == LdnHostState.Idle) return;
            
            Console.WriteLine($"[LDN Host] 接收到 Scan，来自 {srcIp[0]}.{srcIp[1]}.{srcIp[2]}.{srcIp[3]}");
            
            // 构建并发送 ScanResponse
            var response = new ScanResponsePacket { NetworkInfo = _networkInfo };
            var data = response.Build();
            
            SendUdpPacket?.Invoke(srcIp, srcPort, data);
            Console.WriteLine($"[LDN Host] 发送 ScanResponse，目标 {srcIp[0]}.{srcIp[1]}.{srcIp[2]}.{srcIp[3]}:{srcPort}");
        }

        /// <summary>
        /// 处理 TCP Connect 请求
        /// </summary>
        /// <param name="session"></param>
        /// <param name="payload"></param>
        public void HandleConnect(ClientSession session, byte[] payload)
        {
            Console.WriteLine($"[LDN Host] 收到 Connect 请求");
            
            // 解析请求
            var connectPacket = ConnectPacket.Parse(payload);
            var request = connectPacket.Request;
            
            // 检查是否已满
            if (_networkInfo.ParticipantCount >= _networkInfo.MaxParticipants)
            {
                Console.WriteLine("[LDN Host] 房间已满，拒绝连接");
                SendConnectResponse(session, ConnectResult.RoomFull, 0);
                return;
            }
            
            // 分配 NodeId （找第一个空位）
            byte nodeId = 0;
            for (byte i = 0; i < 8; i++)
            {
                if (_networkInfo.Participants[i].IsConnected == 0)
                {
                    nodeId = i;
                    break;
                }
            }

            if (nodeId == 0)
            {
                SendConnectResponse(session, ConnectResult.NodeCountLimitReached, 0);
                return;
            }
            
            // 更新 NodeInfo
            var nodeInfo = request.NodeInfo;
            nodeInfo.NodeId = nodeId;
            nodeInfo.IsConnected = 1;
            nodeInfo.Ip = request.ClientIp;
            Array.Copy(request.ClientMac, nodeInfo.Mac, 6);
            
            // 添加到参与者列表
            _networkInfo.Participants[nodeId] = nodeInfo;
            _networkInfo.ParticipantCount++;
            
            // 保存会话
            session.NodeId = nodeId;
            session.NodeInfo = nodeInfo;
            _clients[nodeId] = session;

            _state = LdnHostState.Active;
            
            Console.WriteLine($"[LDN Host] 客户端已连接： NodeId = {nodeId}, IP = {nodeInfo.Ip}, Name = {nodeInfo.GetUserName()}");
            
            // 发送成功响应
            SendConnectResponse(session, ConnectResult.Success, nodeId);
            
            // 广播 SyncNetwork
            BroadcastSyncNetwork();
            
            OnClientConnected?.Invoke(session);
        }
        
        /// <summary>
        /// 处理客户端断开
        /// </summary>
        /// <param name="session"></param>
        public void HandleDisconnect(ClientSession session)
        {
            if (!_clients.ContainsKey(session.NodeId)) return;
            
            var nodeId = session.NodeId;
            Console.WriteLine($"[LDN Host] 客户端断开连接：NodeId = {nodeId}");
            
            // 从参与者列表移除
            _networkInfo.Participants[nodeId] = new NodeInfo();
            _networkInfo.ParticipantCount--;
            
            // 移除会话
            _clients.Remove(nodeId);
            OnClientDisconnected?.Invoke(session);
            
            // 广播更新
            BroadcastSyncNetwork();
            
            // 如果没有客户端了，回到 AccessPoint 状态
            if (_clients.Count == 0)
            {
                _state = LdnHostState.AccessPoint;
            }
        }
        
        /// <summary>
        /// 主动断开客户端
        /// </summary>
        /// <param name="nodeId"></param>
        /// <param name="reason"></param>
        public void DisconnectClient(byte nodeId, DisconnectReason reason)
        {
            if (!_clients.TryGetValue(nodeId, out var session)) return;
            
            // 发送 Disconnect 包
            var packet = new DisconnectPacket { Reason = reason };
            SendTcpPacket?.Invoke(session, packet.Build());
            
            HandleDisconnect(session);
        }

        /// <summary>
        /// 广播 SyncNetwork 给所有客户端
        /// </summary>
        public void BroadcastSyncNetwork()
        {
            var packet = new SyncNetworkPacket { NetworkInfo = _networkInfo };
            var data = packet.Build(compress : true); // 这又是什么语法？

            foreach (var session in _clients.Values)
            {
                SendTcpPacket?.Invoke(session, data);   
            }
            
            Console.WriteLine($"[LDN Host] 广播 SyncNetwork, 当前 {_networkInfo.ParticipantCount} 个参与者");
        }

        /// <summary>
        /// 更新广告数据并广播
        /// </summary>
        /// <param name="data"></param>
        public void UpdateAdvertiseData(byte[] data)
        {
            var copyLen = Math.Min(data.Length, 384);
            Array.Clear(_networkInfo.AdvertiseData, 0, 384);
            Array.Copy(data, _networkInfo.AdvertiseData, copyLen);
            _networkInfo.AdvertiseDataLength = (ushort)copyLen;
            
            BroadcastSyncNetwork();
        }

        private void SendConnectResponse(ClientSession session, ConnectResult result, byte nodeId)
        {
            var response = new ConnectResponsePacket
            {
                Response = new ConnectResponseData
                {
                    Result = result,
                    NodeId = nodeId,
                    Reserved = new byte[2]
                }
            };
            
            SendTcpPacket?.Invoke(session, response.Build());
        }
        
        // 属性
        public LdnHostState State => _state;
        public NetworkInfo NetworkInfo => _networkInfo;
        public int ClientCount => _clients.Count;
    }

    /// <summary>
    /// 客户端会话信息
    /// </summary>
    public class ClientSession
    {
        public byte NodeId { get; set; }
        public NodeInfo NodeInfo { get; set; }
        public Phase5.TcpSession? TcpSession { get; set; }
        
        // 用于追踪
        public DateTime ConnectedAt { get; set; } = DateTime.Now;
        public DateTime LastActivity { get; set; } = DateTime.Now;
    }
    
    // 6. 辅助工具类
    public static class StructHelper
    {
        /// <summary>
        /// 结构体转字节数组
        /// </summary>
        /// <param name="structure"></param>
        /// <typeparam name="T"></typeparam>
        /// <returns></returns>
        public static byte[] StructToBytes<T>(T structure) where T : struct
        {
            int size = Marshal.SizeOf<T>();
            byte[] bytes = new byte[size];
            
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(structure, ptr, false);
                Marshal.Copy(ptr, bytes, 0, size);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
            
            return bytes;
        }

        /// <summary>
        /// 字节数组转结构体
        /// </summary>
        /// <param name="bytes"></param>
        /// <typeparam name="T"></typeparam>
        /// <returns></returns>
        public static T BytesToStruct<T>(byte[] bytes) where T : struct
        {
            int size = Marshal.SizeOf<T>();
            if (bytes.Length < size)
            {
                // 填充不足的部分
                var padded = new byte[size];
                Array.Copy(bytes, padded, bytes.Length);
                bytes = padded;
            }
            
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(bytes, 0, ptr, size);
                return Marshal.PtrToStructure<T>(ptr);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
    }
    
    // 7. 整合：完整的数据包处理
    public class LdnPacketHandler
    {
        private readonly LdnHost _host;
        private readonly Phase5.RawTcpServer _tcpServer;
        
        // NodeId -> TcpSession 映射
        private readonly Dictionary<string, ClientSession> _tcpToClient = new();
        
        public LdnPacketHandler(LdnHost host, Phase5.RawTcpServer tcpServer)
        {
            _host = host;
            _tcpServer = tcpServer;
            
            // 配置回调
            _host.SendTcpPacket = (client, data) =>
            {
                if (client.TcpSession != null)
                {
                    _tcpServer.Send(client.TcpSession, data);
                }
            };
            
            // TCP 数据接收
            _tcpServer.OnDataReceived += OnTcpDataReceived;
        }

        /// <summary>
        /// 处理 UDP LDN 数据包
        /// </summary>
        /// <param name="srcIp"></param>
        /// <param name="srcPort"></param>
        /// <param name="payload"></param>
        public void HandleUdpLdn(byte[] srcIp, ushort srcPort, byte[] payload)
        {
            var ldn = LdnHeader.Parse(payload);
            if (ldn == null) return;
            
            Console.WriteLine($"[LDN UDP] 类型 = {ldn.Type}, 长度： {ldn.Length}");

            switch (ldn.Type)
            {
                case Phase2.LdnPacketType.Scan :
                    _host.HandleScan(srcIp, srcPort);
                    break;
            }
        }

        /// <summary>
        /// 处理 TCP LDN 数据包
        /// </summary>
        /// <param name="tcpSession"></param>
        /// <param name="data"></param>
        private void OnTcpDataReceived(Phase5.TcpSession tcpSession, byte[] data)
        {
            var ldn = LdnHeader.Parse(data);
            if (ldn == null) return;
            
            Console.WriteLine($"[LDN TCP] 类型 = {ldn.Type}, 长度 = {ldn.Length}");
            
            // 获取或创建 ClientSession
            var clientSession = GetOrCreateClientSession(tcpSession);

            switch (ldn.Type)
            {
                case Phase2.LdnPacketType.Connect:
                    _host.HandleConnect(clientSession, ldn.Payload);
                    break;
                case Phase2.LdnPacketType.Disconnect:
                    _host.HandleDisconnect(clientSession);
                    break;
            }
        }

        private ClientSession GetOrCreateClientSession(Phase5.TcpSession tcpSession)
        {
            if (!_tcpToClient.TryGetValue(tcpSession.Key, out var client))
            {
                client = new ClientSession { TcpSession = tcpSession };
                _tcpToClient[tcpSession.Key] = client;
            }
            return client;
        }
    }
}