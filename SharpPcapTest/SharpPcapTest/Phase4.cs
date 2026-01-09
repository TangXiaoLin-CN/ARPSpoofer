using SharpPcap;
using SharpPcap.LibPcap;

namespace SharpPcapTest;

// ● 第四阶段：ARP 协议与欺骗（必须）
//
//   目标：让 Switch 把发给虚拟 IP 的数据包发到我们的 MAC 地址
//
//   ┌─────────────────────────────────────────────────────────────────┐
//   │  Switch 想发数据给 192.168.166.50，但不知道它的 MAC 地址           │
//   │                                                                 │
//   │  Switch: "谁是 192.168.166.50？告诉我你的 MAC"  (ARP Request)     │
//   │                           │                                     │
//   │                           ▼                                     │
//   │  PC (我们): "我是！我的 MAC 是 XX:XX:XX:XX:XX:XX" (ARP Reply)     │
//   │                           │                                     │
//   │                           ▼                                     │
//   │  Switch: 更新 ARP 表，之后发给 192.168.166.50 的包都发到我们        │
//   └─────────────────────────────────────────────────────────────────┘
//
//   ---
//   1. ARP 协议基础
//
//   ARP 的作用：IP 地址 → MAC 地址 的映射
//
//   设备 A 想发数据给 IP 192.168.1.100：
//   1. 检查 ARP 缓存，有没有 192.168.1.100 的 MAC？
//   2. 没有 → 发送 ARP Request 广播："谁是 192.168.1.100？"
//   3. 192.168.1.100 的设备回复 ARP Reply："我是，MAC 是 XX:XX"
//   4. 设备 A 缓存这个映射，然后发送数据
//
//   ---
//   2. ARP 数据包结构
//
//   以太网帧：
//   ┌─────────────────────────────────────────────────────────────────┐
//   │ 目标 MAC (6) │ 源 MAC (6) │ EtherType=0x0806 (2) │ ARP 数据      │
//   └─────────────────────────────────────────────────────────────────┘
//
//   ARP 数据 (28 字节，针对 IPv4)：
//   ┌─────────────────────────────────────────────────────────────────┐
//   │ 字节 0-1  │ Hardware Type     │ 0x0001 = 以太网                 │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 2-3  │ Protocol Type     │ 0x0800 = IPv4                   │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 4    │ Hardware Size     │ 6 (MAC 地址长度)                │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 5    │ Protocol Size     │ 4 (IP 地址长度)                 │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 6-7  │ Opcode            │ 1 = Request, 2 = Reply          │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 8-13 │ Sender MAC        │ 发送方 MAC 地址                 │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 14-17│ Sender IP         │ 发送方 IP 地址                  │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 18-23│ Target MAC        │ 目标 MAC (Request 时通常为 0)   │
//   ├───────────┼───────────────────┼─────────────────────────────────┤
//   │ 字节 24-27│ Target IP         │ 目标 IP 地址                    │
//   └───────────┴───────────────────┴─────────────────────────────────┘
//
//   ---

public class Phase4
{
    // 3. ARP 数据包解析

    public enum ArpOpcode : ushort
    {
        Request = 1,
        Reply = 2
    }

    public class ArpPacket
    {
        public ushort HardwareType { get; set; } // 通常 0x0001 = 以太网
        public ushort ProtocolType { get; set; } // 通常 0x0800 = IPv4
        public byte HardwareSize { get; set; } // 通常 6
        public byte ProtocolSize { get; set; } // 通常 4
        public ArpOpcode Opcode { get; set; }
        public byte[] SenderMac { get; set; } = new byte[6];
        public byte[] SenderIP { get; set; } = new byte[4];
        public byte[] TargetMac { get; set; } = new byte[6];
        public byte[] TargetIP { get; set; } = new byte[4];

        public bool IsRequest => Opcode == ArpOpcode.Request;
        public bool IsReply => Opcode == ArpOpcode.Reply;

        public string SenderMacString => FormatMAC(SenderMac);
        public string SenderIPString => FormatIP(SenderIP);
        public string TargetMacString => FormatMAC(TargetMac);
        public string TargetIPString => FormatIP(TargetIP);

        private static string FormatMAC(byte[] mac)
            => string.Join(":", mac.Select(b => b.ToString("X2")));

        private static string FormatIP(byte[] ip)
            => string.Join(".", ip);

        /// <summary>
        /// 从原始字节解析 ARP 数据包
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static ArpPacket? Parse(byte[] data)
        {
            if (data.Length < 28) return null;

            var arp = new ArpPacket();

            // Hardware Type （大端序）
            arp.HardwareType = (ushort)((data[0] << 8) | data[1]);

            // Protocol Type （大端序）
            arp.ProtocolType = (ushort)((data[2] << 8) | data[3]);

            // Hardware Size
            arp.HardwareSize = data[4];

            // Protocol Size
            arp.ProtocolSize = data[5];

            // Opcode （大端序）
            arp.Opcode = (ArpOpcode)((data[6] << 8) | data[7]);

            // Sender MAC
            Array.Copy(data, 8, arp.SenderMac, 0, 6);

            // Sender IP
            Array.Copy(data, 14, arp.SenderIP, 0, 4);

            // Target MAC
            Array.Copy(data, 18, arp.TargetMac, 0, 6);

            // Target IP
            Array.Copy(data, 24, arp.TargetIP, 0, 4);

            return arp;
        }
    }

    // 4. 构建 ARP Reply（欺骗的核心）
    public class ArpBuilder
    {
        public static byte[] BuildArpReply(
            byte[] myMac, // 我们的MAC
            byte[] fakeIP, // 我们要冒充的 IP（如 192.168.166.50）
            byte[] targetMac, // Switch 的 MAC
            byte[] targetIP) // Switch 的 IP
        {
            // 完整数据包 = 以太网头 （14） + ARP 数据（28） = 42 字节
            byte[] packet = new byte[42];

            // === 以太网头 （14 字节） ===
            // 目标 MAC （发送给 Switch）
            Array.Copy(targetMac, 0, packet, 0, 6);

            // 源 MAC （ 我们的 MAC）
            Array.Copy(myMac, 0, packet, 6, 6);

            // 以太网类型（ARP） EtherType = ARP (0x0806)
            packet[12] = 0x08;
            packet[13] = 0x06;

            // === ARP 数据 （28 字节） ===
            int offset = 14;

            // Hardware Type = Ethernet （0x0001）
            packet[offset + 0] = 0x00;
            packet[offset + 1] = 0x01;

            // Protocol Type = IPv4 (0x0800)
            packet[offset + 2] = 0x08;
            packet[offset + 3] = 0x00;

            // Hardware Size = 6
            packet[offset + 4] = 6;

            // Protocol Size = 4
            packet[offset + 5] = 4;

            // Opcode = Reply (2)
            packet[offset + 6] = 0x00;
            packet[offset + 7] = 0x02;

            // Sender MAC = 我们的 MAC （关键！ switch 会记住这个）
            Array.Copy(myMac, 0, packet, offset + 8, 6);

            // Sender IP = 我们要冒充的 IP （关键！）
            Array.Copy(fakeIP, 0, packet, offset + 14, 4);

            // Target MAC = Switch 的 MAC 
            Array.Copy(targetMac, 0, packet, offset + 18, 6);

            // Target IP = Switch 的 IP
            Array.Copy(targetIP, 0, packet, offset + 24, 4);

            return packet;
        }
    }

    // 5. 完整的 ARP 欺骗流程
    public class ArpSpoofer
    {
        // private readonly ICaptureDevice _device;
        // private readonly LibPcapLiveDevice? _device;
        private readonly byte[] _myMac; // 我们的 MAC
        private readonly byte[] _fakeIP; // 要冒充的 IP （如 192.168.166.50）
        private readonly PacketSender _sender;

        // 保存发现的 Switch 信息
        private byte[]? _switchMac;
        private byte[]? _switchIP;

        // public ArpSpoofer(ICaptureDevice device, byte[] myMac, byte[] fakeIP)
        // public ArpSpoofer(ICaptureDevice device, byte[] myMac, byte[] fakeIP)
        public ArpSpoofer(PacketSender sender, byte[] myMac, byte[] fakeIP)
        {
            // _device = device;
            _sender = sender;
            _myMac = myMac;
            _fakeIP = fakeIP;
        }

        /// <summary>
        /// 处理收到的数据包
        /// </summary>
        /// <param name="sender"></param>
        /// <param name="e"></param>
        public void OnPacketArrival(object sender, PacketCapture e)
        {
            var data = e.Data;

            // 检查是否是 ARP 包 （EtherType = 0x0806）
            if (data.Length < 42) return;

            ushort etherType = (ushort)((data[12] << 8) | data[13]);
            if (etherType != 0x0806) return;

            // 解析 ARP
            byte[] arpData = new byte[28];
            Array.Copy(data.ToArray(), 14, arpData, 0, 28);

            var arp = ArpPacket.Parse(arpData);
            if (arp == null) return;

            Console.WriteLine(
                $"[ARP] {arp.Opcode} : {arp.SenderIPString} ({arp.SenderMacString}) -> {arp.TargetIPString}");

            // 如果是 ARP Request, 检查是否在问我们冒充的 IP
            if (arp.IsRequest && arp.TargetIP.SequenceEqual(_fakeIP))
            {
                Console.WriteLine($"[ARP] ★ Switch 在问 {arp.TargetIPString} 的 MAC，我们来回答！");

                // 保存 Switch 的信息
                _switchMac = arp.SenderMac;
                _switchIP = arp.SenderIP;

                // 发送 ARP Reply 欺骗
                SendArpReply();
            }
        }

        /// <summary>
        /// 发送 ARP Reply 欺骗包
        /// </summary>
        private void SendArpReply()
        {
            if (_switchMac == null || _switchIP == null) return;

            byte[] reply = ArpBuilder.BuildArpReply(
                _myMac, // 我们的 MAC
                _fakeIP, // 我们要冒充的 IP
                _switchMac, // Switch 的 MAC
                _switchIP // Switch 的 IP
            );

            // _device.SendPacket(reply);
            _sender.Send(reply);
            
            Console.WriteLine($"[ARP] √ 已发送 ARP Reply：{FormatIP(_fakeIP)} -> {FormatMac(_myMac)}");
        }

        /// <summary>
        /// 定期发送免费 ARP, 维持欺骗
        /// </summary>
        public void SendGratuitousArp()
        {
            // 免费 ARP：主动告诉网络 “我是这个IP”
            // 目标 MAC 用广播
            byte[] broadcast = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
            byte[] reply = ArpBuilder.BuildArpReply(
                _myMac,
                _fakeIP,
                broadcast, // 广播给所有人
                _fakeIP // TargetIP = Sender IP (免费 ARP 的特征）
            );

            _sender.Send(reply);
            Console.WriteLine("[ARP] 发送免费 ARP 广播");
        }

        private static string FormatMac(byte[] mac)
            => string.Join(":", mac.Select(b => b.ToString("X2")));

        private static string FormatIP(byte[] ip)
            => string.Join(".", ip);
    }
    
    // 6. 使用示例
    public static void StartARPSpoof(PacketSender sender)
    {
        // 打开设备
        Phase1.TryGetTargetDevice(out var device);
        device.Open(DeviceModes.Promiscuous, 1000);

        // 配置
        // byte[] myMac = { 0x54, 0x8D, 0x5A, 0x30, 0xD6, 0x8A };
        // byte[] fakeIP = { 192, 168, 166, 2 };                  // 要冒充的 Eden IP

        // var spoofer = new ArpSpoofer(device as LibPcapLiveDevice, myMac, fakeIP);
        var spoofer = new ArpSpoofer(sender, Configs.OwnMac, Configs.FakeIP);
        
        // 注册数据包处理
        device .OnPacketArrival += spoofer.OnPacketArrival;
        
        // 启动时先发送一个免费 ARP
        spoofer.SendGratuitousArp();
        
        // 定期发送免费 ARP （保持 ARP 缓存）
        var timer = new System.Timers.Timer(5000); // 每 5 秒
        timer.Elapsed += (s, e) => spoofer.SendGratuitousArp();
        timer.Start();
        
        // 开始捕获
        device.StartCapture();
        
        Console.WriteLine("已开启 ARP 欺骗，按 Enter 停止...");
        Console.ReadLine();
        
        timer.Stop();
        device.StopCapture();
        device.Close();
    }
    
    // 7. ARP 欺骗在你的场景中的工作流程
    //
    // 时间线:
    // ────────────────────────────────────────────────────────────────────
    //
    // 1. [PC] 启动，发送免费 ARP 广播
    // "192.168.166.50 的 MAC 是 02:00:C0:A8:A6:01"
    //
    // 2. [Switch] 配置 IP 为 192.168.166.100，想连接游戏
    //
    // 3. [Switch] 收到 ScanResponse，里面说主机是 192.168.166.50
    //
    // 4. [Switch] 想发 TCP 连接到 192.168.166.50
    // 检查 ARP 缓存... 没有！发送 ARP Request:
    // "谁是 192.168.166.50？"
    //
    // 5. [PC] 捕获到 ARP Request，发送 ARP Reply:
    // "我是 192.168.166.50，MAC 是 02:00:C0:A8:A6:01"
    //
    // 6. [Switch] 更新 ARP 缓存:
    // 192.168.166.50 → 02:00:C0:A8:A6:01
    //
    // 7. [Switch] 发送 TCP SYN 到 192.168.166.50
    // → 实际发到 MAC 02:00:C0:A8:A6:01
    // → PC 用 pcap 捕获到！
    //
    // 8. [PC] 后续处理 TCP 握手...
    // ────────────────────────────────────────────────────────────────────
    
    
    // ---
    // 学习要点总结
    //
    // | 要点                     | 说明                                    |
    // |--------------------------|-----------------------------------------|
    // | ARP 只在同一子网内         | Switch 和冒充 IP 必须在同一子网         |
    // | ARP Reply 不需要 Request  | 可以直接发送"免费 ARP"                  |
    // | 需要定期刷新               | ARP 缓存会过期，需要定期发送            |
    // | MAC 地址可以自定义         | 使用 02:xx:xx:xx:xx:xx 开头表示本地管理 |
    //
    // 完成这个阶段后，Switch 发给虚拟 IP 的所有数据包都会发到我们这里了！下一阶段学习如何处理 LDN 协议状态机。
}