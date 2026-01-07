using SharpPcap;

namespace SharpPcapTest;

// 第二阶段：协议解析 (最初规划的)
// 目标：解析出有意义的信息
// 原始字节 ──► 以太网帧 ──► IP 头 ──► UDP/TCP 头 ──► LDN 数据
// 数据包结构：
// ┌─────────────────────────────────────────────────────────────┐
// │ 以太网帧头 (14 bytes)                                        │
// │ ┌─────────────┬─────────────┬─────────┐                     │
// │ │ 目标 MAC (6)│ 源 MAC (6)  │ 类型 (2)│                     │
// │ └─────────────┴─────────────┴─────────┘                     │
// ├─────────────────────────────────────────────────────────────┤
// │ IP 头 (20 bytes, 无选项时)                                   │
// │ ┌─────┬─────┬─────────┬─────────┬─────────┬────────────────┐│
// │ │ Ver │ IHL │ 总长度   │ 标识    │ TTL/协议│ 源IP/目标IP      ││
// │ └─────┴─────┴─────────┴─────────┴─────────┴────────────────┘│
// ├─────────────────────────────────────────────────────────────┤
// │ UDP 头 (8 bytes)                                            │
// │ ┌─────────────┬─────────────┬─────────┬─────────┐          │
// │ │ 源端口 (2)  │ 目标端口 (2)│ 长度 (2)│ 校验和(2)│          │
// │ └─────────────┴─────────────┴─────────┴─────────┘          │
// ├─────────────────────────────────────────────────────────────┤
// │ LDN 协议头 (12 bytes)                                       │
// │ ┌─────────────┬──────┬──────────┬──────────┬────────┐      │
// │ │ Magic (4)   │Type(1)│Compress(1)│ Len (2) │ DecLen │      │
// │ │ 0x11451400  │      │          │         │  (2)   │      │
// │ └─────────────┴──────┴──────────┴──────────┴────────┘      │
// ├─────────────────────────────────────────────────────────────┤
// │ LDN 数据 (变长)                                             │
// │ - Scan: 空                                                  │
// │ - ScanResponse: NetworkInfo (480 bytes)                     │
// │ - Connect: NodeInfo                                         │
// │ - SyncNetwork: NetworkInfo                                  │
// └─────────────────────────────────────────────────────────────┘
// 需要实现：
// 1. 以太网帧解析器
// 2. IP 头解析器
// 3. UDP/TCP 头解析器
// 4. LDN 协议头解析器


//---------------------------------------------------------------
// 第二阶段：协议解析（完成第一阶段后，第二次对话后给的）
//
// 目标：从原始字节中解析出有意义的信息
//
// 原始字节 ──► 以太网帧 ──► IP 头 ──► UDP/TCP 头 ──► LDN 数据
//
// ---
// 1. 数据包的层次结构
//
// ┌─────────────────────────────────────────────────────────────────┐
// │                      完整的网络数据包                            │
// ├─────────────────────────────────────────────────────────────────┤
// │ 以太网头      │ IP 头        │ UDP 头    │ 应用层数据           │
// │ (14 bytes)   │ (20+ bytes)  │ (8 bytes) │ (LDN 协议)           │
// ├─────────────────────────────────────────────────────────────────┤
// │ 偏移 0       │ 偏移 14      │ 偏移 34   │ 偏移 42              │
// └─────────────────────────────────────────────────────────────────┘
//


public class Phase2
{
    // 2. 以太网帧解析 (Ethernet Frame)
    //
    // 0                   1                   2                   3
    // 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // ├─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┤
    // │                    目标 MAC 地址 (6 字节)                       │
    // ├───────────────────────────────────────────────────────────────┤
    // │                    源 MAC 地址 (6 字节)                         │
    // ├───────────────────────────────────────────────────────────────┤
    // │         以太网类型 (2 字节)         │       数据...            │
    // └───────────────────────────────────────────────────────────────┘
    
    /// <summary>
    /// 以太网帧解析结果
    /// </summary>
    public class EthernetFrame
    {
        //byte（无符号 8 位整数） 类型，1字节； ushort 类型（无符号16位整数），2字节
        public byte[] DestinationMac { get; set; } = new byte[6]; // 目标MAC地址，6字节
        public byte[] SourceMac { get; set; } = new byte[6]; // 源MAC地址，6字节
        public ushort EtherType { get; set; } // 以太网类型，2字节
        public byte[] Payload { get; set; } = []; // 载荷 （这里我不太懂，以太网帧不是14字节吗，不是固定的吗？ 怎么还带数据呢）
                                                  // （看上面的 “ 1. 数据包的层次结构 ”，14字节之后应该是ip 头，udp头，应用层数据，这些应该被统称为以太网帧的数据了）
        
        // 常见的 EtherType(以太网类型) 值
        public const ushort Ipv4 = 0x800;
        public const ushort Arp = 0x806;
        public const ushort Ipv6 = 0x86DD;
        
        public bool IsIPv4 => EtherType == Ipv4;
        public bool IsARP => EtherType == Arp;
        public bool IsIPv6 => EtherType == Ipv6;

        public string DestinationMacString => FormatMAC(DestinationMac);
        public string SourceMacString => FormatMAC(SourceMac);

        // 语法解释
        //     All 方法：这是 LINQ 提供的一个扩展方法，用于检查序列中的所有元素是否都满足指定条件
        //     b => b == 0xFF：这是一个 Lambda 表达式
        //     b 是参数（代表数组中的每个字节）
        //     => 是 Lambda 操作符
        //     b == 0xFF 是条件表达式（检查每个字节是否等于 0xFF）
        public bool IsBroadcast => DestinationMac.All(b => b == 0xFF); //（这里是什么语法？）
        
        // 语法解释
        // 1. LINQ 的 Select 方法
        // mac.Select(b => b.ToString("X2"))
        // 将 byte[] 数组中的每个字节转换为十六进制字符串
        // 2. Lambda 表达式
        // b => b.ToString("X2")
        //     b 是参数（代表数组中的每个字节）
        // => 是 Lambda 操作符
        //     b.ToString("X2") 是格式化为两位大写十六进制
        // 3. 字符串格式化
        // "X2" 格式说明符：两位大写十六进制数
        //     例如：255 → "FF"，10 → "0A"
        // 4. string.Join 方法
        // string.Join(":", ...)
        // 用冒号连接所有十六进制字符串
        private static string FormatMAC(byte[] mac)
            => string.Join(":", mac.Select(b => b.ToString("X2"))); // （这里又是什么语法？）
        
        /// <summary>
        /// 从原始字节解析以太网帧
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static EthernetFrame? Parse(byte[] data) // （这里返回类型后面带问号又是什么语法？）
        { 
            // ## 引用类型与可空性的说明
            //
            // ### C# 中的引用类型特性
            //
            // - **[EthernetFrame] 是引用类型**
            //         - 作为类，它确实是一个引用类型
            //               - 引用类型默认情况下可以为 `null`
            //
            //     - **可空引用类型语法 `?`**
            //     - `EthernetFrame?` 明确表示此类型可为 `null`
            // - 这是 C# 8.0 的可空引用类型功能
            //
            // ### 为什么需要 `?` 语法
            //
            // 1. **编译器警告机制**
            //     - 在可空上下文中，[EthernetFrame] 被认为不可为 `null`
            // - `EthernetFrame?` 允许 `null` 值而不产生警告
            //
            // 2. **方法设计意图**
            //     - [Parse]方法在数据无效时需要返回 `null`
            //         - `EthernetFrame?` 清楚表明可能返回 `null`
            //
            // 3. **类型安全**
            //     ```csharp
            // // 调用者必须检查 null
            // var frame = EthernetFrame.Parse(data);
            // if (frame != null) { /* 使用 frame */ }
            // ```
            //
            //
            // ### 实际应用
            //
            // - [EthernetFrame]作为类确实可以为 `null`
            //     - `?` 语法是为了在编译时提供更好的类型安全检查
            //     - 帮助开发者明确知道这个方法可能返回 `null`，需要进行检查
            
            // 最小长度检查： 14字节头
            
            if (data.Length < 14) return null;

            var frame = new EthernetFrame();
            
            Array.Copy(data,0, frame.DestinationMac, 0, 6); // 拷贝目标MAC地址，字节：0-5
            Array.Copy(data,6, frame.SourceMac, 0, 6); // 拷贝源MAC地址，字节：6-11

            frame.EtherType = (ushort)((data[12] << 8) | data[13]); // 以太网类型，字节： 12-13， 从网络字节序（大端序）转换为主机字节序。
            
            //payload , 从字节14开始
            frame.Payload = new byte[data.Length - 14];
            Array.Copy(data, 14, frame.Payload, 0, frame.Payload.Length);
            
            return frame;
        }
    }
    
    // 3. IP 头解析 (IPv4 Header)
    //
    //  0                   1                   2                   3
    //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // ├─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┤
    // │Version│  IHL  │    TOS        │          Total Length         │
    // ├───────────────┼───────────────┼───────────────────────────────┤
    // │         Identification        │Flags│      Fragment Offset    │
    // ├───────────────┼───────────────┼───────────────────────────────┤
    // │      TTL      │   Protocol    │         Header Checksum       │
    // ├───────────────────────────────────────────────────────────────┤
    // │                       Source IP Address                       │
    // ├───────────────────────────────────────────────────────────────┤
    // │                    Destination IP Address                     │
    // ├───────────────────────────────────────────────────────────────┤
    // │                    Options (如果 IHL > 5)                      │
    // └───────────────────────────────────────────────────────────────┘
    
    /// <summary>
    /// Ipv4 头解析结果
    /// </summary>
    public class IPv4Header
    {
        public byte Version { get; set; }                               // 版本 （应该是4）
        public byte IHL { get; set; }                                   // 头长度 (单位：4字节）
                                                                        // （Internet Header Length | 含义：互联网头部长度 | 作用：表示 IP 头部的长度，以 4 字节（32 位）为单位）
                                                                        
        public byte TOS { get; set; }                                   // 服务类型
                                                                        // （Type of Service | 含义：服务类型 | 作用：用于指定数据包的优先级和传输特性）
                                                                        
        public ushort TotalLength { get; set; }                         // 总长度
        public ushort Identification { get; set; }                      // 标识
                                                                        // （含义：标识符/身份识别 | 作用：1.用于唯一标识一个IP数据包 2.同一个数据包的所有分片都使用相同的Identification值 3.便于接收端识别和重组分片）
                                                                        
        public byte Flags { get; set; }                                 // 标志
                                                                        // （含义：标志位 | 组成：3位标志位，其中：1.Bit 0：保留位（必须为0） 2.Bit 1：DF（Don't Fragment）位 - 不分片标志 3.Bit 2：MF（More Fragments）位 - 更多分片标志）
                                                                        // （作用：1.控制数据包是否可以分片 2.指示是否还有后续分片）
                                                                        
        public ushort FragmentOffset { get; set; }                      // 碎片偏移
                                                                        // （含义：碎片偏移/分片偏移 | 作用：1.指示当前分片在原始数据包中的位置 2.以8字节为单位计算偏移量 3.用于数据包分片的正确重组）
                                                                        
        public byte TTL { get; set; }                                   // 生存时间
                                                                        // （Time To Live 含义：生存时间 作用：指定数据包在网络中可以经过的最大路由器跳数）
                                                                        
        public byte Protocol { get; set; }                              // 协议
        public ushort HeaderChecksum { get; set; }                      // 头校验和
                                                                        // （含义：头部校验和 | 作用：1.用于验证IP头部的完整性 2.检测传输过程中头部数据是否发生错误 3.计算方法为对IP头部进行校验和计算）
                                                                        //          ## IP头部校验和计算方法
                                                                        //
                                                                        //          ### 校验和算法原理
                                                                        //
                                                                        //         - **算法**：使用**反码求和校验**（One's Complement Sum）
                                                                        //         - **计算范围**：仅对IP头部进行校验，不包括数据部分
                                                                        //
                                                                        //          ### 计算步骤
                                                                        //
                                                                        //         1. **初始化**
                                                                        //         - 将 [HeaderChecksum]字段置为 0
                                                                        //
                                                                        //         2. **分组求和**
                                                                        //         - 将IP头部按16位（2字节）分组
                                                                        //         - 对所有16位组进行反码求和
                                                                        //
                                                                        //         3. **处理进位**
                                                                        //         - 如果有进位，将进位加回到低位
                                                                        //
                                                                        //         4. **取反**
                                                                        //         - 对最终结果取反，得到校验和
                                                                        //
                                                                        //          ### 代码实现示例
                                                                        //
                                                                        //         ```csharp
                                                                        //         public ushort CalculateHeaderChecksum()
                                                                        //         {
                                                                        //             // 将IP头部字节转换为16位数组
                                                                        //             byte[] headerBytes = GetHeaderBytes(); // 获取IP头部字节
                                                                        //             ushort checksum = 0;
                                                                        //     
                                                                        //             // 按16位分组求和
                                                                        //             for (int i = 0; i < headerBytes.Length; i += 2)
                                                                        //             {
                                                                        //                 ushort value = (ushort)((headerBytes[i] << 8) | headerBytes[i + 1]);
                                                                        //                 checksum = (ushort)(checksum + value);
                                                                        //         
                                                                        //                 // 处理进位
                                                                        //                 if (checksum < value) // 发生溢出
                                                                        //                     checksum++; // 将进位加回去
                                                                        //             }
                                                                        //     
                                                                        //             // 取反得到校验和
                                                                        //             return (ushort)~checksum;
                                                                        //         }
                                                                        //         ```
                                                                        //
                                                                        //
                                                                        //          ### 验证过程
                                                                        //
                                                                        //         - 接收端使用相同算法计算校验和
                                                                        //         - 如果结果为0（或0xFFFF），说明头部未损坏
                                                                        //         - 这是一种简单但有效的错误检测机制
                                                                        
        public byte[] SourceIP { get; set; } = new byte[4];             // 源IP
        public byte[] DestinationIP { get; set; } = new byte[4];        // 目标IP
        public byte[] Payload { get; set; } = []; // 载荷
        
        // 常见协议号
        public const byte ICMP = 1; 
        
        //## ICMP协议说明
        //
        // ### 基本信息
        // - **全称**：Internet Control Message Protocol（互联网控制消息协议）
        // - **协议号**：[ICMP] = 1
        // - **层次**：网络层协议（与IP协议同层）
        //
        // ### 主要功能
        // 1. **错误报告**
        //    - 报告IP数据包传输过程中的错误
        //    - 通知发送方网络问题（如目标不可达）
        //
        // 2. **网络诊断**
        //    - 支持ping命令（ICMP Echo请求/响应）
        //    - 支持traceroute等网络诊断工具
        //
        // 3. **控制消息**
        //    - 传输控制和错误消息
        //    - 不传输用户数据
        //
        // ### 常见应用场景
        // - **Ping命令**：使用ICMP Echo请求和响应
        // - **网络连通性测试**
        // - **路由跟踪**：与[TTL]机制配合实现
        // - **错误通知**：如"主机不可达"、"超时"等
        //
        // ### 特点
        // - **无连接**：不需要建立连接
        // - **基于IP**：封装在IP数据包中传输
        // - **重要性**：是IP协议的重要补充，用于网络管理和故障排查
                
        public const byte TCP = 6;
        public const byte UDP = 17;
        
        public bool IsTCP => Protocol == TCP;
        public bool IsUDP => Protocol == UDP;

        public int HeaderLength => IHL * 4; // 实际头长度 （字节）
        
        public string SourceIPString => $"{SourceIP[0]}.{SourceIP[1]}.{SourceIP[2]}.{SourceIP[3]}";
        public string DestinationIPString => $"{DestinationIP[0]}.{DestinationIP[1]}.{DestinationIP[2]}.{DestinationIP[3]}";

        public static IPv4Header? Parse(byte[] data)
        {
            // 最小长度检查：20字节
            if (data.Length < 20) return null;
            
            var header = new IPv4Header();
            
            // 字节0：Version（高四位） + IHL （低四位）
            header.Version = (byte)(data[0] >> 4);
            header.IHL = (byte)(data[0] & 0x0F);
            
            // 检查版本
            if (header.Version != 4) return null;
            
            // 检查头长度 （最小为 5，即 20 字节）
            if (header.IHL < 5) return null;

            // 检查数据长度
            int headerLen = header.IHL * 4;
            if (data.Length < headerLen) return null;
            
            // 字节 1：TOS
            header.TOS = data[1];
            
            // 字节 2-3：Total Length （从网络字节序（大端序）转换为主机字节序。）
            header.TotalLength = (ushort)((data[2] << 8) | data[3]);
            
            // 字节 4-5：Identification
            header.Identification = (ushort)((data[4] << 8) | data[5]);
            
            // 字节 6-7：Flags（3位） + Fragment Offset（13位）
            header.Flags = (byte)(data[6] >> 5);
            header.FragmentOffset = (ushort)((data[6] & 0x1F) << 8 | data[7]);
            
            // 字节 8：TTL
            header.TTL = data[8];
            
            // 字节 9：Protocol
            header.Protocol = data[9];
            
            // 字节 10-11：Header Checksum
            header.HeaderChecksum = (ushort)((data[10] << 8) | data[11]);
            
            // 字节 12-15：Source IP
            Array.Copy(data, 12, header.SourceIP, 0, 4);
            
            // 字节 16-19：Destination IP
            Array.Copy(data, 16, header.DestinationIP, 0, 4);

            // Payload： 从 headerLen 开始
            if (data.Length > headerLen)
            {
                header.Payload = new byte[data.Length - headerLen];
                Array.Copy(data, headerLen, header.Payload, 0, data.Length - headerLen);
            }

            return header;
        }
    }
    
    
    // 4. UDP 头解析
    //
    //  0                   1                   2                   3
    //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // ├─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┤
    // │          Source Port          │        Destination Port       │
    // ├───────────────────────────────┼───────────────────────────────┤
    // │            Length             │           Checksum            │
    // ├───────────────────────────────────────────────────────────────┤
    // │                           Data ...                            │
    // └───────────────────────────────────────────────────────────────┘

    /// <summary>
    /// UDP 头解析结果
    /// </summary>
    public class UdpHeader
    {
        public ushort SourcePort { get; set; }
        public ushort DestinationPort { get; set; }
        public ushort Length { get; set; }
        public ushort Checksum { get; set; }
        public byte[] Payload { get; set; } = [];
        
        /// <summary>
        /// 从原始字节中解析 UDP 头
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static UdpHeader? Parse(byte[] data)
        { 
            // UDP 头固定 8 字节
            if (data.Length < 8) return null;
            
            var header = new UdpHeader();
            
            // 字节 0-1：Source Port （从网络字节序（大端序）转换为主机字节序。）
            header.SourcePort = (ushort)((data[0] << 8) | data[1]);
            
            // 字节 2-3：Destination Port （从网络字节序（大端序）转换为主机字节序。）
            header.DestinationPort = (ushort)((data[2] << 8) | data[3]);
            
            // 字节 4-5：Length （从网络字节序（大端序）转换为主机字节序。）
            header.Length = (ushort)((data[4] << 8) | data[5]);
            
            // 字节 6-7：Checksum （从网络字节序（大端序）转换为主机字节序。）
            header.Checksum = (ushort)((data[6] << 8) | data[7]);
            
            // Payload： 从 8 字节开始
            if (data.Length > 8)
            {
                header.Payload = new byte[data.Length - 8];
                Array.Copy(data, 8, header.Payload, 0, data.Length - 8);
            }

            return header;
        }
    }
    
    // 5. TCP 头解析 (基础版)
    //
    //  0                   1                   2                   3
    //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // ├─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┤
    // │          Source Port          │       Destination Port        │
    // ├───────────────────────────────────────────────────────────────┤
    // │                        Sequence Number                        │
    // ├───────────────────────────────────────────────────────────────┤
    // │                    Acknowledgment Number                      │
    // ├───────┼───────┼─┼─┼─┼─┼─┼─┼───────────────────────────────────┤
    // │  Data │       │U│A│P│R│S│F│                                   │
    // │ Offset│ Res.  │R│C│S│S│Y│I│            Window                 │
    // │       │       │G│K│H│T│N│N│                                   │
    // ├───────────────────────────────┼───────────────────────────────┤
    // │           Checksum            │        Urgent Pointer         │
    // ├───────────────────────────────────────────────────────────────┤
    // │                    Options (如果 Data Offset > 5)              │
    // └───────────────────────────────────────────────────────────────┘
    
    
    // ## TCP三次握手和四次挥手流程
    //
    // ### 三次握手（建立连接）
    //
    // #### 过程
    // 1. **第一次握手**：客户端发送 [SYN] 包
    //    - 设置 [SYN] 标志位
    //    - 客户端进入 `SYN_SENT` 状态
    //
    // 2. **第二次握手**：服务器响应 [SYN]+[ACK] 包
    //    - 设置 [SYN] 和 [ACK] 标志位
    //    - 服务器进入 `SYN_RECEIVED` 状态
    //
    // 3. **第三次握手**：客户端发送 [ACK] 包
    //    - 设置 [ACK] 标志位
    //    - 连接建立完成
    //
    // #### 作用
    // - 同步双方的初始序列号
    // - 确认双方的发送和接收能力
    //
    // ### 四次挥手（断开连接）
    //
    // #### 过程
    // 1. **第一次挥手**：客户端发送 [FIN] 包
    //    - 设置 [FIN] 标志位
    //    - 客户端进入 `FIN_WAIT_1` 状态
    //
    // 2. **第二次挥手**：服务器响应 [ACK] 包
    //    - 设置 [ACK] 标志位
    //    - 服务器进入 `CLOSE_WAIT` 状态
    //
    // 3. **第三次挥手**：服务器发送 [FIN] 包
    //    - 设置 [FIN] 标志位
    //    - 服务器进入 `LAST_ACK` 状态
    //
    // 4. **第四次挥手**：客户端发送 [ACK] 包
    //    - 设置 [ACK] 标志位
    //    - 连接断开完成
    //
    // #### 作用
    // - 优雅地断开连接
    // - 确保双方都完成数据传输
    //
    // ### 为什么需要四次挥手
    // - 服务器可能还有数据未发送完成
    // - 需要等待服务器数据传输完毕后才能断开连接
    // - 确保数据的完整性传输
    
    /// <summary>
    /// TCP 头解析结果
    /// </summary>
    public class TcpHeader
    { 
        public ushort SourcePort { get; set; }          // 源端口
        public ushort DestinationPort { get; set; }     // 目标端口
        public uint SequenceNumber { get; set; }        // 序列号
                                                        // （含义：发送方数据流的字节序列号 | 作用：1.标识发送的数据字节顺序 2.用于数据重组和去重 3.每发送一个字节，序列号递增1 | 初始值：随机生成（SYN阶段））
                                                        
        public uint AcknowledgementNumber { get; set; } // 确认号
                                                        // （含义：期望接收的下一个字节序列号 | 作用：1.确认已成功接收的数据 2.告知发送方下一次应发送的数据位置 3.实现TCP的可靠传输机制 | 计算方式：已接收的最高序列号 + 1）
                                                        
        public byte DataOffset { get; set; }            // 数据偏移
        public byte Flags { get; set; }                 // 标志
        public ushort Window { get; set; }              // 窗口
                                                        // （含义：接收方的接收缓冲区容量 | 作用：1.控制流量控制机制 2.告知发送方当前可接收的数据量 3.防止发送方发送过快导致接收方缓冲区溢出 | 单位：字节数 | 机制：接收方通过此字段告知发送方自己的接收能力）
                                                        
        public ushort Checksum { get; set; }            // 校验和
        public ushort UrgentPointer { get; set; }       // 紧急指针 （含义：紧急数据指针 | 作用：1.指向紧急数据的结束位置 2.仅在URG标志位被设置时有效 3.标识需要优先处理的数据 | 使用场景：当需要发送紧急数据时（如中断信号） | 配合标志：与URG标志位配合使用）
        public byte[] PayLoad { get; set; } = [];       // 载荷
        
        // TCP 标志位
        public bool FIN => (Flags & 0x01) != 0;         // Finish 连接终止标志，表示发送方数据发送完毕
        public bool SYN => (Flags & 0x02) != 0;         // Synchronize 同步标志，用于建立连接时的三次握手
        public bool RST => (Flags & 0x04) != 0;         // Reset 重置标志，用于异常中断连接
        public bool PSH => (Flags & 0x08) != 0;         // Push 推送标志，要求接收方立即处理数据
        public bool ACK => (Flags & 0x10) != 0;         // Acknowledgment 确认标志，确认收到的数据
        public bool URG => (Flags & 0x20) != 0;         // Urgent 紧急标志，表示有紧急数据需要处理
        
        public int HeaderLength => DataOffset * 4;

        public string FlagsString
        {
            get
            {
                var flags = new List<string>();
                if (SYN) flags.Add("SYN");
                if (ACK) flags.Add("ACK");
                if (FIN) flags.Add("FIN");
                if (RST) flags.Add("RST");
                if (PSH) flags.Add("PSH");
                if (URG) flags.Add("URG");
                return string.Join(",", flags);
            }
        }
        
        /// <summary>
        /// 从原始字节解析 TCP 头
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static TcpHeader? Parse(byte[] data)
        { 
            // TCP 头最小 20 字节
            if (data.Length < 20) return null;
            
            var header = new TcpHeader();
            
            // 字节 0-1: Source Port
            header.SourcePort = (ushort)((data[0] << 8) | data[1]);
            
            // 字节 2-3: Destination Port
            header.DestinationPort = (ushort)((data[2] << 8) | data[3]);
            
            // 字节 4-7: Sequence Number
            header.SequenceNumber = (uint)((data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7]);
            
            // 字节 8-11: Acknowledgement Number
            header.AcknowledgementNumber = (uint)((data[8] << 24) | (data[9] << 16) | (data[10] << 8) | data[11]);
            
            // 字节 12：Data Offset (高4位) + Reserved (低4位)
            header.DataOffset = (byte)(data[12] >> 4);
            
            // 字节 13：Flags
            header.Flags = data[13];
            
            // 字节 14-15: Window
            header.Window = (ushort)((data[14] << 8) | data[15]);
            
            // 字节 16-17: Checksum
            header.Checksum = (ushort)((data[16] << 8) | data[17]);
            
            // 字节 18-19: Urgent Pointer
            header.UrgentPointer = (ushort)((data[18] << 8) | data[19]);
            
            // Payload
            int headerLen = header.DataOffset * 4;
            if (data.Length > headerLen)
            {
                header.PayLoad = new byte[data.Length - headerLen];
                Array.Copy(data, headerLen, header.PayLoad, 0, header.PayLoad.Length);
            }

            return header;
        }

    }
    
    // 6. LDN 协议头解析
    //
    //  0                   1                   2                   3
    //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // ├─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┴─┤
    // │                     Magic (0x11451400)                        │
    // ├───────────────┼───────────────┼───────────────────────────────┤
    // │     Type      │   Compressed  │            Length             │
    // ├───────────────────────────────┼───────────────────────────────┤
    // │       Decompress Length       │           Reserved            │
    // ├───────────────────────────────────────────────────────────────┤
    // │                           Data ...                            │
    // └───────────────────────────────────────────────────────────────┘
    
    /// <summary>
    /// LDN 包类型
    /// </summary>
    public enum LdnPacketType : byte
    {
        Scan = 0,              // 扫描请求
        ScanResponse = 1,      // 扫描响应
        Connect = 2,           // 连接请求
        ConnectResponse = 3,   // 连接响应
        Disconnect = 4,        // 断开连接
        SyncNetwork = 5,       // 同步网络信息
        DisconnectClient = 6,  // 断开客户端
    }

    /// <summary>
    /// LDN 协议头解析结果
    /// </summary>
    public class LdnHeader
    {
        public const uint LDN_MAGIC = 0x11451400; // LDN 协议魔数， uint 无符号32位整数
        public const int HEADER_SIZE = 12; // LDN 协议头大小 （单位字节）
        
        public uint Magic { get; set; }                 // LDN 协议魔数
        public LdnPacketType Type { get; set; }         // LDN 包类型
        public byte Compressed { get; set; }
        public ushort Length { get; set; }              // 压缩后的长度
        public ushort DecompressLength { get; set; }    // 解压后的长度
        public ushort Reserved { get; set; }            // 保留字段
        public byte[] Payload { get; set; } = [];       // 载荷
        
        public bool IsValid => Magic == LDN_MAGIC;
        public bool IsCompressed => Compressed == 1;

        /// <summary>
        /// 从原始字节解析 LDN 头
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static LdnHeader? Parse(byte[] data)
        {
            // 最少 12 字节
            if (data.Length < HEADER_SIZE) return null;
            
            var header = new LdnHeader();
            
            // 字节 0-3: Magic (小端序)
            header.Magic = BitConverter.ToUInt32(data, 0);

            if (header.Magic != LDN_MAGIC) return null;
            
            // 字节 4: Type
            header.Type = (LdnPacketType)data[4];
            
            // 字节 5: Compressed
            header.Compressed = data[5];
            
            // 字节 6-7: Length （小端序）
            header.Length = BitConverter.ToUInt16(data, 6);
            
            // 字节 8-9: DecompressLength （小端序）
            header.DecompressLength = BitConverter.ToUInt16(data, 8);
            
            // 字节 10-11: Reserved （小端序）
            header.Reserved = BitConverter.ToUInt16(data, 10);
            
            // Payload
            if (data.Length > HEADER_SIZE)
            {
                int payloadLen = Math.Min(header.Length, data.Length - HEADER_SIZE);
                header.Payload = new byte[payloadLen];
                Array.Copy(data, HEADER_SIZE, header.Payload, 0, payloadLen);
            }

            return header;
        }
    }

    // 7. 完整解析示例：串联所有层
    
    /// <summary>
    /// ldn数据包完整解析回调
    /// </summary>
    /// <param name="sender"></param>
    /// <param name="e"></param>
    public static void ParsePacket(object sender, PacketCapture e)
    {
        // 第 1 层： 解析以太网帧
        var ethernet = EthernetFrame.Parse(e.Data.ToArray());
        if (ethernet == null) return;
        
        // 第 2 层： 解析 IP 头
        var ip = IPv4Header.Parse(ethernet.Payload);
        if (ip == null) return;
        
        // 第 3 层： 解析传输层
        if (ip.IsUDP)
        {
            var udp = UdpHeader.Parse(ip.Payload);
            if (udp == null) return;
            
            Console.WriteLine($"[UDP] 端口:{ udp.SourcePort } -> { udp.DestinationPort }");
            
            // 第 4 层： 如果是 LDN 端口，解析 LDN 协议
            if (udp.DestinationPort == 11452 || udp.SourcePort == 11452)
            { 
                var ldn = LdnHeader.Parse(udp.Payload);
                if (ldn != null && ldn.IsValid)
                {
                    Console.WriteLine($"[LDN] 类型：{ ldn.Type }， 长度：{ldn.Length}， 压缩状态：{ldn.IsCompressed}");
                }
            }
        }else if (ip.IsTCP)
        {
            var tcp = TcpHeader.Parse(ip.Payload);
            if (tcp == null) return;
            
            Console.WriteLine($"[TCP] 端口:{ tcp.SourcePort } -> { tcp.DestinationPort }");
        }
        
        Console.WriteLine();
    }
    
    // ---
    // 学习要点总结
    //
    // | 层次   | 字节序             | 关键点                              |
    // |--------|--------------------|-------------------------------------|
    // | 以太网 | 大端序 (EtherType)  | MAC 地址识别，广播判断              |
    // | IP     | 大端序             | IHL 决定头长度，Protocol 决定下一层 |
    // | UDP    | 大端序             | 固定 8 字节头                       |
    // | TCP    | 大端序             | DataOffset 决定头长度，Flags 很重要 |
    // | LDN    | 小端序             | Magic 验证，Type 决定数据含义       |
    //
    // 注意：网络协议通常是大端序，但 LDN 协议使用小端序（因为 Switch 是小端序架构）。
}