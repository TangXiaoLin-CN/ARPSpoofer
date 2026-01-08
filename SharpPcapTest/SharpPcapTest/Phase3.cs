using SharpPcap;

namespace SharpPcapTest;

    // 第三阶段：数据包构建与发送 (最初规划的)
    // 目标：能够构建并发送响应包
    // LDN 数据 ──► 添加 LDN 头 ──► 添加 UDP 头 ──► 添加 IP 头 ──► 添加以太网头 ──► 发送
    // 需要实现：
    // 1. 计算 IP 校验和
    // 2. 计算 UDP 校验和（可选，可以填 0）
    // 3. 构建完整的以太网帧
    // 4. 通过 pcap 发送
    // ---


    // 第三阶段：数据包构建与发送 （完成第二阶段后，第三次对话给的，中途我提到了ARP欺骗的必要性，因此似乎AI删掉了一些内容）
    //
    // 目标：能够构建完整的网络数据包并发送
    //
    // 应用数据 ──► LDN头 ──► UDP头 ──► IP头 ──► 以太网头 ──► 发送
    // ↑
    // 计算校验和
    //
    // ---

public class Phase3
{
    // 1. IP 校验和计算
    // IP 校验和是必须的，否则数据包会被丢弃。

    
    /// <summary>
    /// 计算 IP 头校验和
    /// 算法：将头部按 16 位分组求和，取反
    /// </summary>
    /// <param name="header"></param>
    /// <returns></returns>
    public static ushort CalculateIPChecksum(byte[] header)
    {
        // 确保校验和字段为 0 （计算时不包含自己）
        // 校验和位于字节 10-11

        uint sum = 0;
        
        // 按 16 位 （2字节） 分组求和
        for (int i = 0; i < header.Length; i += 2)
        {
            ushort word;

            if (i + 1 < header.Length)
            {
                word = (ushort)((header[i] << 8) | header[i + 1]);
            }
            else
            {
                // 奇数长度，最后一个字节补 0 
                word = (ushort)(header[i] << 8);
            }
            
            sum += word;
        }

        // 处理进位：将高 16 位加到低 16 位
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        // 取反
        return (ushort)~sum;
    }
    
    // 2. UDP 校验和计算（可选）
    // UDP 校验和在 IPv4 中是可选的，可以填 0 表示不使用。但如果要计算：

    
    /// <summary>
    /// 计算 UDP 校验和 （包含伪头部）
    /// </summary>
    /// <returns></returns>
    public static ushort CalculateUDPChecksum(
        byte[] sourceIP,  // 4 字节
        byte[] destIP,    // 4 字节
        byte[] udpHeader, // 8 字节
        byte[] udpData
        )
    {
        uint sum = 0;
        
        // 1. 伪头部 （12 字节）
        // 源 IP
        sum += (uint)((sourceIP[0] << 8) | sourceIP[1]);
        sum += (uint)((sourceIP[2] << 8) | sourceIP[3]);
        
        // 目标 IP
        sum += (uint)((destIP[0] << 8) | destIP[1]);
        sum += (uint)((destIP[2] << 8) | destIP[3]);
        
        // 协议 （UDP = 17)
        sum += 17;
        
        // UDP 长度
        ushort udpLength = (ushort)(udpHeader.Length + udpData.Length);
        sum += udpLength;
        
        // 2. UDP 头 + 数据
        byte[] udpPacket = new byte[udpHeader.Length + udpData.Length];
        Array.Copy(udpHeader, 0, udpPacket, 0, udpHeader.Length);
        Array.Copy(udpData, 0, udpPacket, udpHeader.Length, udpData.Length);
        
        // 确保校验和字段为 0 （字节 6-7）
        udpPacket[6] = 0;
        udpPacket[7] = 0;
        
        for (int i = 0; i < udpPacket.Length; i += 2)
        {
            ushort word;
            if (i + 1 < udpPacket.Length)
                word = (ushort)((udpPacket[i] << 8) | udpPacket[i + 1]);
            else
                word = (ushort)(udpPacket[i] << 8);
            sum += word;
        }
        
        // 处理进位
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        
        // 取反，如果结果为 0， 返回 0xFFFF
        ushort checksum = (ushort)~sum;
        return checksum == 0 ? (ushort)0xFFFF : checksum;
    }
    
    // 3. 构建 UDP 数据包（完整示例）
    public class PacketBuilder
    {
        public static byte[] BuildUdpPacket(
            byte[] srcMac,  // 源 MAC （6 字节）
            byte[] dstMac,  // 目标 MAC （6 字节）
            byte[] srcIp,   // 源 IP （4 字节）
            byte[] dstIp,   // 目标 IP （4 字节）
            ushort srcPort, // 源端口
            ushort dstPort, // 目标端口
            byte[] payload  // 应用层数据
        )
        {
            // === 1. 构建 UDP 头 （8 字节） ===
            byte[] udpHeader = new byte[8];
            
            // 源端口 （大端序）
            udpHeader[0] = (byte)(srcPort >> 8);
            udpHeader[1] = (byte)(srcPort & 0xFF);
            
            // 目标端口
            udpHeader[2] = (byte)(dstPort >> 8);
            udpHeader[3] = (byte)(dstPort & 0xFF);
            
            // UDP 长度 （头 + 数据）
            ushort udpLength = (ushort)(payload.Length + 8);
            udpHeader[4] = (byte)(udpLength >> 8);
            udpHeader[5] = (byte)(udpLength & 0xFF);
            
            // 校验和 （设为 0， 表示不使用）
            udpHeader[6] = 0;
            udpHeader[7] = 0;
            
            // === 2. 构建 IP 头 （20 字节，无选项） ===
            byte[] ipHeader = new byte[20];
            
            // Version（4） + IHL (5) = 0X45
            ipHeader[0] = 0x45;
            
            // TOS
            ipHeader[1] = 0;
            
            // Total Length (IP头 + UDP 头 + 数据)
            ushort totalLength = (ushort)(20 + 8 + payload.Length);
            ipHeader[2] = (byte)(totalLength >> 8);
            ipHeader[3] = (byte)(totalLength & 0xFF);
            
            // Identification (可以是随机数或递增）
            ushort id = (ushort)(new Random().Next(0, 65535));
            ipHeader[4] = (byte)(id >> 8);
            ipHeader[5] = (byte)(id & 0xFF);
            
            // Flags + Fragment Offset (不分片）
            ipHeader[6] = 0x40;
            ipHeader[7] = 0;
            
            // TTL
            ipHeader[8] = 64;
            
            // Protocol (UDP = 17)
            ipHeader[9] = 17;
            
            // IP 头校验和 （先填 0 ，后面计算）
            ipHeader[10] = 0;
            ipHeader[11] = 0;
            
            // 源 IP
            Array.Copy(srcIp, 0,  ipHeader, 12, 4);
            
            // 目标 IP
            Array.Copy(dstIp, 0, ipHeader, 16, 4);
            
            // 计算 IP 校验和
            ushort ipChecksum = CalculateIPChecksum(ipHeader);
            ipHeader[10] = (byte)(ipChecksum >> 8);
            ipHeader[11] = (byte)(ipChecksum & 0xFF);
            
            // === 3. 构建以太网帧头 （14 字节） ===
            byte[] ethernetHeader = new byte[14];
            
            // 目标 MAC
            Array.Copy(dstMac, 0, ethernetHeader, 0, 6);
            
            // 源 MAC
            Array.Copy(srcMac, 0, ethernetHeader, 6, 6);
            
            // EtherType (IPv4 = 0x0800)
            ethernetHeader[12] = 0x08;
            ethernetHeader[13] = 0x00;
            
            // === 4. 组装完整数据包 ===
            int totalSize = 14 + 20 + 8 + payload.Length;
            byte[] packet = new byte[totalSize];

            int offset = 0;
            Array.Copy(ethernetHeader, 0, packet, offset, 14);
            offset += 14;
            Array.Copy(ipHeader, 0, packet, offset, 20);
            offset += 20;
            Array.Copy(udpHeader, 0, packet, offset, 8);
            offset += 8;
            Array.Copy(payload, 0, packet, offset, payload.Length);
            
            return packet;
        }
    }
    
    // 4. 发送数据包
    public static void SendLDNPacket(Phase1 phase1)
    {
        // 构建数据包
        byte[] srcMac = { 0x02, 0x00, 0xC0, 0xA8, 0xA6, 0x01 }; // 自定义 MAC
        byte[] dstMac = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };  // 广播
        byte[] srcIP = { 192, 168, 166, 1 };
        byte[] dstIP = { 192, 168, 166, 255 };  // 广播地址
        ushort srcPort = 11452;
        ushort dstPort = 11452;
        
        // LDN Scan 数据包 （只有头， 没有 payload）
        byte[] ldnScan = new byte[12];
        
        // Magic （小端序）
        ldnScan[0] = 0x00;
        ldnScan[1] = 0x14;
        ldnScan[2] = 0x45;
        ldnScan[3] = 0x11;
        
        // Type = 0 (Scan)
        ldnScan[4] = 0;
        
        //其他字段为0
        
        byte[] packet = PacketBuilder.BuildUdpPacket(srcMac, dstMac, srcIP, dstIP, srcPort, dstPort, ldnScan);
        
        //发送
        phase1.TrySendPacket(packet);
    }
    
    // 5. 广播 MAC 地址 vs 单播
    
    // // 广播 （发送给所有设备）
    // byte[] broadcastMac = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    //
    // // 单播 （发送给指定设备）
    // // 需要知道目标的 MAC 地址， 通常从之前捕获的包中获取
    // byte[] switchMAC = { 0x98, 0x41, 0x5C, 0x12, 0x34, 0x56 };  // Switch 的 MAC
    
    // 6. 实用技巧：从捕获的包中提取信息
    public static void WithdrawInfoCallCb(object sender, PacketCapture e)
    {
        // 保存 Switch 的 MAC 和 IP ， 用于后续回复
        byte[]? switchMac = null;
        byte[]? switchIp = null;
        
        var eth = Phase2.EthernetFrame.Parse(e.Data.ToArray());
        if (eth == null || !eth.IsIPv4) return;

        var ip = Phase2.IPv4Header.Parse(eth.Payload);
        if (ip == null || !ip.IsUDP) return;
        
        var udp = Phase2.UdpHeader.Parse(ip.Payload);
        if (udp == null || udp.DestinationPort != 11452) return;
        
        var ldn = Phase2.LdnHeader.Parse(udp.Payload);
        if (ldn == null || !ldn.IsValid) return;

        if (ldn.Type == Phase2.LdnPacketType.Scan)
        {
            // 保存 Switch 信息
            switchMac = eth.SourceMac;
            switchIp = ip.SourceIP;
            
            Console.WriteLine($"捕获到 Switch：MAC = {eth.SourceMacString}, IP = {ip.SourceIP}");
            
            // 现在可以构建 ScanResponse 回复给这个 Switch
            // SendScanResponse(switchMac, switchIp, ...);
        }
    }
    
    // 学习要点总结
    //
    // | 要点           | 说明                                            |
    // |----------------|------------------------------------------------|
    // | IP 校验和      | 必须计算，否则包被丢弃                            |
    // | UDP 校验和     | IPv4 中可以填 0                                 |
    // | 字节序         | 网络协议用大端序，LDN 用小端序                    |
    // | 数据包组装顺序 | 从内到外构建，从外到内组装                         |
    // | MAC 地址       | 广播用 FF:FF:FF:FF:FF:FF，单播需要知道目标 MAC    |
    //
    // 学完这个阶段后，你就能构建并发送任意的网络数据包了。下一阶段我们学习 ARP 欺骗，这是让 Switch 把包发给我们的关键！
}