using System.Text;
using SharpPcap;
using SharpPcap.LibPcap;

namespace SharpPcapTest;

// ● 第五阶段：TCP 会话管理（用 pcap 实现）
//
//   目标：在原始数据包层面实现 TCP 通信，不依赖操作系统的网络栈
//
//   ┌─────────────────────────────────────────────────────────────────┐
//   │  为什么需要自己实现 TCP？                                        │
//   │                                                                 │
//   │  因为我们用 ARP 欺骗冒充的 IP 不是本机 IP                        │
//   │  操作系统会丢弃目标 IP 不是自己的数据包                          │
//   │  所以我们需要用 pcap 直接处理原始 TCP 包                         │
//   └─────────────────────────────────────────────────────────────────┘
//
//   ---
//   1. TCP 三次握手回顾
//
//   客户端 (Switch)                     服务端 (我们)
//        │                                   │
//        │ ─── SYN (seq=x) ────────────────► │  第一次握手
//        │                                   │
//        │ ◄── SYN-ACK (seq=y, ack=x+1) ───  │  第二次握手
//        │                                   │
//        │ ─── ACK (seq=x+1, ack=y+1) ─────► │  第三次握手
//        │                                   │
//        │           连接建立！               │
//        │                                   │
//        │ ─── PSH-ACK (data) ────────────►  │  数据传输
//        │ ◄── ACK ───────────────────────   │
//        │                                   │
//
//   ---
//   2. TCP 状态机（服务端视角）
//
//                       ┌───────────┐
//                       │  LISTEN   │  等待连接
//                       └─────┬─────┘
//                             │ 收到 SYN
//                             ▼
//                       ┌───────────┐
//                       │ SYN_RCVD  │  发送 SYN-ACK
//                       └─────┬─────┘
//                             │ 收到 ACK
//                             ▼
//                       ┌───────────┐
//                       │ESTABLISHED│  连接建立
//                       └─────┬─────┘
//                             │ 收到 FIN
//                             ▼
//                       ┌───────────┐
//                       │CLOSE_WAIT │  发送 ACK，等待关闭
//                       └─────┬─────┘
//                             │ 发送 FIN
//                             ▼
//                       ┌───────────┐
//                       │ LAST_ACK  │  等待最后的 ACK
//                       └─────┬─────┘
//                             │ 收到 ACK
//                             ▼
//                       ┌───────────┐
//                       │  CLOSED   │  连接关闭
//                       └───────────┘
//
//   ---

public class Phase5
{
    // 3. TCP 会话管理类
    public enum TcpState
    {
        Listen,         // 等待连接
        SynReceived,    // 收到 SYN
        Established,    // 连接建立
        CloseWait,      // 等待关闭
        LastAck,        // 等待最后的 ACK
        Closed          // 连接关闭
    }

    /// <summary>
    /// TCP 会话信息
    /// </summary>
    public class TcpSession
    {
        // 连接标识
        public byte[] RemoteIP { get; set; } = new byte[4];
        public byte[] LocalIP { get; set; } = new byte[4];
        public ushort RemotePort { get; set; }
        public ushort LocalPort { get; set; }
        
        // MAC 地址 （用于构建以太网帧）
        public byte[] RemoteMac { get; set; } = new byte[6];
        public byte[] LocalMac { get; set; } = new byte[6];
        
        // TCP 状态
        public TcpState State { get; set; } = TcpState.Listen;
        
        // 序列号管理
        public uint SendSeq { get; set; }       // 我们发送的序列号
        public uint RecvSeq { get; set; }       // 期望收到的序列号 （对方的）
        public uint SendAck { get; set; }       // 我们发送的确认号
        
        // 接收缓冲区
        public List<byte> RecvBuffer { get; } = new();
        
        // 唯一标识 （用于查找对话）
        public string Key => $"{FormatIP(RemoteIP)}:{RemotePort}-{FormatIP(LocalIP)}:{LocalPort}";
        
        private static string FormatIP(byte[] ip) => $"{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}";
    }
    
    // 4. TCP 服务端核心实现
    public class RawTcpServer
    {
        // private readonly LibPcapLiveDevice? _device;
        private readonly PacketSender _sender;
        private readonly byte[] _localMac;
        private readonly byte[] _localIP;         // 我们冒充的 IP
        private readonly ushort _localPort;
        
        // 会话管理
        private readonly Dictionary<string, TcpSession> _sessions = new();
        
        // 数据接收事件
        public event Action<TcpSession, byte[]>? OnDataReceived;
        
        // public RawTcpServer(LibPcapLiveDevice? device, byte[] localMac, byte[] localIP, ushort localPort)
        public RawTcpServer(PacketSender sender, byte[] localMac, byte[] localIP, ushort localPort)
        {
            // _device = device;
            _sender = sender;
            _localMac = localMac;
            _localIP = localIP;
            _localPort = localPort;
        }

        /// <summary>
        /// 处理收到的数据包
        /// </summary>
        /// <param name="data"></param>
        public void OnPacketArrival(byte[] data)
        {
            // 解析以太网帧
            var eth = Phase2.EthernetFrame.Parse(data);
            if (eth == null || !eth.IsIPv4) return;
            
            // 解析 IP 头
            var ip = Phase2.IPv4Header.Parse(eth.Payload);
            if (ip == null || !ip.IsTCP) return;
            
            // 检查目标 IP 是否是我们冒充的 IP
            if (!ip.DestinationIP.SequenceEqual(_localIP)) return;
            
            // 解析 TCP 头
            var tcp = Phase2.TcpHeader.Parse(ip.Payload);
            if (tcp == null) return;
            
            // 检查目标端口
            if (tcp.DestinationPort != _localPort) return;
            
            Console.WriteLine($"[TCP] {ip.SourceIPString}:{tcp.SourcePort} -> {ip.DestinationIPString}:{tcp.DestinationPort}");

            // 获取或创建会话
            var session = GetOrCreateSession(eth.SourceMac, ip.SourceIP, tcp.SourcePort);
            
            // 根据 TCP 标志处理
            if (tcp.SYN && !tcp.ACK)
            {
                HandleSyn(session, tcp);
            }
            else if (tcp.ACK)
            {
                if (session.State == TcpState.SynReceived)
                {
                    HandleAckAfterSynAck(session, tcp);
                }
                else if (session.State == TcpState.Established)
                {
                    HandleDataOrAck(session, tcp);
                }
            }

            if (tcp.FIN)
            {
                HandleFin(session, tcp);
            }
        }

        private TcpSession GetOrCreateSession(byte[] remoteMac, byte[] remoteIP, ushort remotePort)
        {
            var key = $"{FormatIP(remoteIP)}:{remotePort}-{FormatIP(_localIP)}:{_localPort}";

            if (!_sessions.TryGetValue(key, out var session))
            {
                session = new TcpSession()
                {
                    RemoteMac = remoteMac.ToArray(),
                    RemoteIP = remoteIP.ToArray(),
                    RemotePort = remotePort,
                    LocalMac = _localMac.ToArray(),
                    LocalIP = _localIP.ToArray(),
                    LocalPort = _localPort,
                    SendSeq = (uint)new Random().Next(1000, 100000),    // 随机初始序列号
                    State = TcpState.Listen
                };
                _sessions[key] = session;
            }

            return session;
        }
        
        /// <summary>
        /// 处理 SYN (第一次握手）
        /// </summary>
        /// <param name="session"></param>
        /// <param name="tcp"></param>
        private void HandleSyn(TcpSession session, Phase2.TcpHeader tcp)
        { 
            Console.WriteLine($"[TCP] 收到SYN, 发送 SYN-ACK");

            session.RecvSeq = tcp.SequenceNumber + 1;   // 期望下一个序列号
            session.SendAck = session.RecvSeq;
            session.State = TcpState.SynReceived;
            
            // 发送 SYN-ACK
            SendTcpPacket(session, TcpFlags.SYN | TcpFlags.ACK, Array.Empty<byte>());
            session.SendSeq++;  // SYN 占用一个序列号
        }
        
        /// <summary>
        /// 处理 ACK （第三次握手后）
        /// </summary>
        /// <param name="session"></param>
        /// <param name="tcp"></param>
        private void HandleAckAfterSynAck(TcpSession session, Phase2.TcpHeader tcp)
        {
            if (tcp.AcknowledgementNumber == session.SendSeq)
            {
                Console.WriteLine($"[TCP] 三次握手完成！建立连接");
                session.State = TcpState.Established;
            }
        }
        
        /// <summary>
        /// 处理数据或纯 ACK
        /// </summary>
        /// <param name="session"></param>
        /// <param name="tcp"></param>
        private void HandleDataOrAck(TcpSession session, Phase2.TcpHeader tcp)
        {
            // 如果有数据
            if (tcp.PayLoad.Length > 0)
            {
                Console.WriteLine($"[TCP] 收到数据... 长度:{tcp.PayLoad.Length}");
                
                // 更新期望的序列号
                session.RecvSeq = tcp.SequenceNumber + (uint)tcp.PayLoad.Length;
                session.SendAck = session.RecvSeq;
                
                // 发送 ACK
                SendTcpPacket(session, TcpFlags.ACK, Array.Empty<byte>());
                
                // 触发数据接收事件
                OnDataReceived?.Invoke(session, tcp.PayLoad);
            }
        }

        /// <summary>
        /// 处理 FIN （连接关闭）
        /// </summary>
        /// <param name="session"></param>
        /// <param name="tcp"></param>
        private void HandleFin(TcpSession session, Phase2.TcpHeader tcp)
        {
            Console.WriteLine($"[TCP] 收到FIN, 关闭连接");

            session.RecvSeq = tcp.SequenceNumber + 1;
            session.SendAck = session.RecvSeq;
            session.State = TcpState.CloseWait;
            
            // 发送 ACK
            SendTcpPacket(session, TcpFlags.ACK, Array.Empty<byte>());
            
            // 发送 FIN
            SendTcpPacket(session, TcpFlags.FIN | TcpFlags.ACK, Array.Empty<byte>());
            session.State = TcpState.LastAck;
        }

        /// <summary>
        /// 发送数据给客户端
        /// </summary>
        /// <param name="session"></param>
        /// <param name="data"></param>
        public void Send(TcpSession session, byte[] data)
        {
            if (session.State != TcpState.Established)
            {
                Console.WriteLine("[TCP] 连接未建立，无法发送数据");
                return;
            }

            SendTcpPacket(session, TcpFlags.PSH | TcpFlags.ACK, data);
            session.SendSeq += (uint)data.Length;
        }
        
        /// <summary>
        /// 构建并发送 TCP 数据包
        /// </summary>
        /// <param name="session"></param>
        /// <param name="flags"></param>
        /// <param name="data"></param>
        private void SendTcpPacket(TcpSession session, TcpFlags flags, byte[] data)
        {
            byte[] packet = TcpPacketBuilder.Build(
                session.LocalMac,
                session.RemoteMac,
                session.LocalIP,
                session.RemoteIP,
                session.LocalPort,
                session.RemotePort,
                session.SendSeq,
                session.SendAck,
                flags,
                data
            );

            try
            {
                // _device.SendPacket(packet);
                _sender.Send(packet);
            }
            catch (Exception)
            {

                Console.WriteLine("发送出错了！！");
            }
        }

        private static string FormatIP(byte[] ip) => $"{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}";
    }
    
    [Flags]
    public enum TcpFlags : Byte
    {
        FIN = 0x01,
        SYN = 0x02,
        RSP = 0x04,
        PSH = 0x08,
        ACK = 0x10,
        URG = 0x20
    }
    
    
    // 5. TCP 数据包构建器
    public static class TcpPacketBuilder
    {
        public static byte[] Build(
            byte[] srcMac,
            byte[] dstMac,
            byte[] srcIP,
            byte[] dstIP,
            ushort srcPort,
            ushort dstPort,
            uint seqNum,
            uint ackNum,
            TcpFlags flags,
            byte[] data)
        {
            // TCP 头 （20 字节， 无选项）
            byte[] tcpHeader = new byte[20];
            
            // 源端口
            tcpHeader[0] = (byte)(srcPort >> 8);
            tcpHeader[1] = (byte)(srcPort & 0xFF);
            
            // 目标端口
            tcpHeader[2] = (byte)(dstPort >> 8);
            tcpHeader[3] = (byte)(dstPort & 0xFF);
            
            // 序列号
            tcpHeader[4] = (byte)(seqNum >> 24);
            tcpHeader[5] = (byte)(seqNum >> 16);
            tcpHeader[6] = (byte)(seqNum >> 8);
            tcpHeader[7] = (byte)(seqNum & 0xFF);
            
            // 确认号
            tcpHeader[8] = (byte)(ackNum >> 24);
            tcpHeader[9] = (byte)(ackNum >> 16);
            tcpHeader[10] = (byte)(ackNum >> 8);
            tcpHeader[11] = (byte)(ackNum & 0xFF);
            
            // 数据偏移 （5 * 4 = 20 字节） + 保留位
            tcpHeader[12] = 0x50; // 5 << 4
            
            // 标志位
            tcpHeader[13] = (byte)flags;
            
            // 窗口大小
            tcpHeader[14] = 0xFF; // 65535
            tcpHeader[15] = 0xFF;

            // 校验和
            tcpHeader[16] = 0;
            tcpHeader[17] = 0;
            
            // 紧急指针
            tcpHeader[18] = 0;
            tcpHeader[19] = 0;
            
            // 计算 TCP 校验和
            ushort checksum = CalculateTcpChecksum(srcIP, dstIP, tcpHeader, data);
            tcpHeader[16] = (byte)(checksum >> 8);
            tcpHeader[17] = (byte)(checksum & 0xFF);
            
            // 构建 IP 头
            int totalLength = 20 + 20 + data.Length; // IP头 + TCP 头 + 数据
            byte[] ipHeader = BuildIPHeader(srcIP, dstIP, (ushort)totalLength);

            // 构建以太网帧
            byte[] packet = new byte[14 + 20 + 20 + data.Length];
            int offset = 0;
            
            // 以太网头
            Array.Copy(dstMac, 0, packet, offset, 6);
            offset += 6;
            Array.Copy(srcMac, 0, packet, offset, 6);
            offset += 6;
            packet[offset++] = 0x08; // IPv4
            packet[offset++] = 0x00;
            
            // IP 头
            Array.Copy(ipHeader, 0, packet, offset, 20);
            offset += 20;
            
            // TCP 头
            Array.Copy(tcpHeader, 0, packet, offset, 20);
            offset += 20;
            
            // 数据
            if (data.Length > 0)
            {
                Array.Copy(data, 0, packet, offset, data.Length);
            }
            
            return packet;
        }
    }
    
    private static byte[] BuildIPHeader(byte[] srcIP, byte[] dstIP, ushort totalLength)
    {
        byte[] header = new byte[20];
        
        header[0] = 0x45;                               // Version + IHL
        header[1] = 0;                                  // TOS
        header[2] = (byte)(totalLength >> 8);           
        header[3] = (byte)(totalLength & 0xFF);
        header[4] = (byte)(new Random().Next(0, 255));  // ID
        header[5] = (byte)(new Random().Next(0, 255));
        header[6] = 0x40;                               // Dont Fragment
        header[7] = 0;
        header[8] = 64;                                 // TTL
        header[9] = 6;                                  // Protocol: TCP
        header[10] = 0;                                 // Checksum (先填0）
        header[11] = 0;
        Array.Copy(srcIP, 0, header, 12, 4);
        Array.Copy(dstIP, 0, header, 16, 4);
        
        // 计算 IP 校验和
        ushort checksum = CalculateIPChecksum(header);
        header[10] = (byte)(checksum >> 8);
        header[11] = (byte)(checksum & 0xFF);

        return header;
    }

    private static ushort CalculateTcpChecksum(byte[] srcIP, byte[] dstIP, byte[] tcpHeader, byte[] data)
    {
        uint sum = 0;
        
        // 伪头部
        sum += (uint)((srcIP[0] << 8) | srcIP[1]);
        sum += (uint)((srcIP[2] << 8) | srcIP[3]);
        sum += (uint)((dstIP[0] << 8) | dstIP[1]);
        sum += (uint)((dstIP[2] << 8) | dstIP[3]);
        sum += 6;
        sum += (uint)(tcpHeader.Length + data.Length);
        
        // TCP 头
        for (int i = 0; i < tcpHeader.Length; i += 2)
        {
            sum += (uint)((tcpHeader[i] << 8) | tcpHeader[i + 1]);
        }
        
        // 数据
        for (int i = 0; i < data.Length; i += 2)
        {
            if (i + 1 < data.Length)
            {
                sum += (uint)((data[i] << 8) | data[i + 1]);
            }
            else
            {
                sum += (uint)(data[i] << 8);
            }
        }
        
        // 处理进位
        while (sum >> 16 != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        
        return (ushort)~sum;
    }
    
    private static ushort CalculateIPChecksum(byte[] ipHeader)
    {
        uint sum = 0;
        
        for (int i = 0; i < ipHeader.Length; i += 2)
        {
            sum += (uint)((ipHeader[i] << 8) | ipHeader[i + 1]);
        }
        
        while (sum >> 16 != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        
        return (ushort)~sum;
    }
    
    
    // 6. 使用示例

    public static void StartTCPListen(PacketSender packetSender)
    {
        // 配置
        // byte[] myMac = { 0xF8, 0x75, 0xA4, 0xB5, 0xF0, 0x5A }; // F8:75:A4:B5:F0:5A
        // byte[] fakeIP = { 192, 168, 166, 2 }; // 冒充的IP
        // ushort port = 11452;
        
        // 打开设备
        Phase1.TryGetTargetDevice(out var device);
        device.Open(DeviceModes.Promiscuous, 1000);
        
        // 创建 TCP 服务器 
        var tcpServer = new RawTcpServer(packetSender, Configs.OwnMac, Configs.FakeIP, Configs.LDNProtocolPort);
        
        // 处理收到的数据
        tcpServer.OnDataReceived += (session, data) =>
        {
            Console.WriteLine($"[TCP] 收到数据: {BitConverter.ToString(data)}");
            
            // 回复数据
            tcpServer.Send(session, Encoding.UTF8.GetBytes("Hello from server!"));
        };
        
        // 注册数据包处理
        device.OnPacketArrival += (sender, e) =>
        {
            tcpServer.OnPacketArrival(e.Data.ToArray());
        };
        
        static string FormatIP(byte[] ip) => $"{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}";
        
        // 启动
        device.StartCapture();
        Console.WriteLine($"TCP 服务器已启动, 监听 {FormatIP(Configs.FakeIP)}:{Configs.LDNProtocolPort}");
        Console.ReadLine();
        
    }
}

  // 7. 关键点总结
  //
  // | 要点             | 说明                         |
  // |------------------|------------------------------|
  // | 序列号 (Seq)     | 我们发送的数据的字节位置     |
  // | 确认号 (Ack)     | 期望收到的下一个字节位置     |
  // | SYN/FIN 占序列号 | SYN 和 FIN 各占用 1 个序列号 |
  // | 校验和必须正确   | TCP 校验和包含伪头部         |
  // | 状态机           | 必须正确跟踪连接状态         |
  //


  // 8. 测试方法
  //
  // PC-A (运行你的程序)           PC-B (测试机)
  // 192.168.1.50                 192.168.166.1/16
  // 冒充 192.168.166.2:11452
  //
  // 1. PC-A 启动 ARP 欺骗 + TCP 服务器
  // 2. PC-B: telnet 192.168.166.2 11452
  // 3. 观察 PC-A 的输出：
  //    [TCP] SYN 收到
  //    [TCP] 发送 SYN-ACK
  //    [TCP] 三次握手完成！
  //    [TCP] 收到数据...


  // 这个阶段的内容比较复杂，建议先理解原理，再逐步实现和调试。有问题随时问！