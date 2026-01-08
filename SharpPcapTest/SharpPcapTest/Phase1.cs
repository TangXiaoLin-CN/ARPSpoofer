using SharpPcap.LibPcap;

namespace SharpPcapTest;
using SharpPcap;

// 第一阶段：数据包捕获与观察
// 目标：能看到 Switch 发出的数据包
// ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
// │   网络接口    │ ──► │  Pcap 捕获   │ ──► │  控制台打印   │
// └──────────────┘     └──────────────┘     └──────────────┘
// 需要实现：
// 1. 列出网络接口
// 2. 打开网络接口进行捕获
// 3. 设置过滤器（BPF）
// 4. 捕获数据包并打印原始字节
// 学习点：
// - SharpPcap 的基本使用
// - BPF 过滤器语法
// - 异步数据包接收
// ---

public class Phase1
{
    /// <summary>
    /// 打印所有设备列表
    /// </summary>
    public void PrintDevicesList()
    {
        //获取所有网络设备
        var devices = CaptureDeviceList.Instance;
        
        Console.WriteLine($"找到 {devices.Count} 个网络接口 \n");

        for (int i = 0; i < devices.Count; i++)
        {
            var device = devices[i];
            
            Console.WriteLine($"设备[{ i }]：{ device.Name }");
            Console.WriteLine($"     描述：{ device.Description }");

            if (device is SharpPcap.LibPcap.LibPcapLiveDevice libPcapDevice)
            {
                Console.WriteLine($"     友好名称：{ libPcapDevice.Interface?.FriendlyName }");
                
                //打印 Ip 地址
                foreach (var addr in libPcapDevice.Interface?. Addresses ?? [])
                {
                    if (addr.Addr?.ipAddress != null)
                    {
                        Console.WriteLine($"     IP:{ addr.Addr?.ipAddress }");
                    }
                }
            }
        }
        
        Console.WriteLine();
    }
    
        /// <summary>
    /// 尝试使用自定义回调和异步方式捕获数据包
    /// </summary>
    public void TryCapturePacketAsync(PacketArrivalEventHandler cb, string BPFFilter = "")
    {
        var devices = CaptureDeviceList.Instance;

        if (devices.Count == 0)
        {
            Console.WriteLine("没有找到网络接口，请检查是否安装了 WinPcap 或者 Npcap");
            return;
        }

        LibPcapLiveDevice liveDevice = null;
        
        //查找友好名称为 “以太网” 的网卡，对这个网卡进行数据捕获
        foreach (var device in devices)
        {
            if (device is LibPcapLiveDevice libPcapLiveDevice)
            {
                if ((libPcapLiveDevice.Interface?.FriendlyName ?? "").StartsWith("以太网"))
                {
                    liveDevice = libPcapLiveDevice;
                    break;
                }
            }
        }

        if (liveDevice == null)
        {
            Console.WriteLine("没有找到以太网！");
            return;
        }
        
        //注册数据包到达事件
        liveDevice.OnPacketArrival += cb;
        
        // 打开设备
        // 参数：DeviceModes.DataTransferUdp = 混杂模式 （捕获所有包，不只是发给本机的）
        // 参数： 1000 = 读取超时 （毫秒）
        liveDevice.Open(DeviceModes.DataTransferUdp, 1000);

        // //使用 BPF 过滤器
        // // BPF 过滤器语法示例:
        // // "udp"                    - 只捕获 UDP 包
        // // "tcp"                    - 只捕获 TCP 包
        // // "port 80"                - 只捕获端口 80 的包
        // // "udp port 11452"         - 只捕获 UDP 端口 11452
        // // "host 192.168.1.100"     - 只捕获特定 IP 的包
        // // "ether host aa:bb:cc:dd:ee:ff" - 只捕获特定 MAC 的包
        // // "udp and port 11452"     - 组合条件
        // liveDevice.Filter = "tcp port 11452 or udp port 11452";//过滤 tcp 端口 11452 或 udp 端口 11452 的数据包

        liveDevice.Filter = BPFFilter;
        
        Console.WriteLine($"正在监听： {liveDevice.Description}");
        Console.WriteLine("按 Enter 停止... \n");
        
        // 开始捕获
        liveDevice.StartCapture();
        
        // 等待用户按键
        Console.ReadLine();
        
        //停止捕获
        liveDevice.StopCapture();
        liveDevice.Close();
        
        Console.WriteLine("已停止捕获");
    }

    /// <summary>
    /// 尝试使用异步方式捕获数据包
    /// </summary>
    public void TryCapturePacketAsync()
    {
        TryCapturePacketAsync((sender, e) =>
        {
            var time = e.Header.Timeval.Date;
            var len = e.Data.Length;
            
            Console.WriteLine($"[{time:HH:mm:ss.fff}] 捕获到数据包： {len} 字节"); //这里的.fff是指毫秒部分，有几个f那么就有几位毫秒
            
            //打印前 64字节的十六进制
            var bytesToPrint = Math.Min(64, len); //限定打印长度
            Console.WriteLine($" 数据：{BitConverter.ToString(e.Data.ToArray(), 0 , bytesToPrint)}");
            
            Console.WriteLine("数据解析:");
            ParsePacket(e.Data);
            
            Console.WriteLine();
        });
    }

    /// <summary>
    /// 尝试使用同步方式捕获数据包
    /// </summary>
    public void TryCapturePacketSync()
    {
        var devices = CaptureDeviceList.Instance;

        if (devices.Count == 0)
        {
            Console.WriteLine("没有找到网络接口，请检查是否安装了 WinPcap 或者 Npcap");
            return;
        }

        LibPcapLiveDevice liveDevice = null;
        
        //查找友好名称为 “以太网” 的网卡，对这个网卡进行数据捕获
        foreach (var device in devices)
        {
            if (device is LibPcapLiveDevice libPcapLiveDevice)
            {
                if ((libPcapLiveDevice.Interface?.FriendlyName ?? "").StartsWith("以太网"))
                {
                    liveDevice = libPcapLiveDevice;
                    break;
                }
            }
        }

        if (liveDevice == null)
        {
            Console.WriteLine("没有找到以太网！");
            return;
        }
        
        liveDevice.Open(DeviceModes.Promiscuous, 1000);
        
        Console.WriteLine("等待数据包....");

        int retryCounter = 0;
        
        //GetNextPacket 会阻塞直到收到数据包或超时
        while (true)
        {
            var result = liveDevice.GetNextPacket(out var packet);

            if (result == GetPacketStatus.PacketRead)
            {
                var time = packet.Header.Timeval.Date;
                var len = packet.Data.Length;
                
                Console.WriteLine($"[{time:HH:mm:ss.fff}] 捕获到数据包： {len} 字节"); //这里的.fff是指毫秒部分，有几个f那么就有几位毫秒
                
                //打印前 64字节的十六进制
                var bytesToPrint = Math.Min(64, len); //限定打印长度
                
                Console.WriteLine($" 数据：{BitConverter.ToString(packet.Data.ToArray(), 0 , bytesToPrint)}");
                
                Console.WriteLine("数据解析:");
                ParsePacket(packet.Data);
                
                Console.WriteLine("输入End结束接收，输入其他任意内容继续接受！");

                var content = Console.ReadLine();
                
                if (content == "End")
                {
                    break;
                }
                
                retryCounter = 0;
            }
            else if (result == GetPacketStatus.ReadTimeout)
            {
                if (retryCounter < 3)
                {
                    retryCounter++;
                    Console.WriteLine($"等待超时，继续等待。 正在重试第{retryCounter}次");
                }
                else
                {
                    Console.WriteLine($"等待超时，超过最大重试次数，已停止捕获！");
                    break;
                }
            }
            else
            {
                //错误或设备关闭
                break;
            }
        }
    }

    /// <summary>
    /// 尝试发送数据包
    /// </summary>
    public void TrySendPacket(byte[] packet)
    {
        var devices = CaptureDeviceList.Instance;

        if (devices.Count == 0)
        {
            Console.WriteLine("没有找到网络接口，请检查是否安装了 WinPcap 或者 Npcap");
            return;
        }

        LibPcapLiveDevice liveDevice = null;
        
        // 查找友好名称为 “以太网” 的网卡，对这个网卡进行数据捕获
        foreach (var device in devices)
        {
            if (device is LibPcapLiveDevice libPcapLiveDevice)
            {
                if ((libPcapLiveDevice.Interface?.FriendlyName ?? "").StartsWith("以太网"))
                {
                    liveDevice = libPcapLiveDevice;
                    break;
                }
            }
        }

        if (liveDevice == null)
        {
            Console.WriteLine("没有找到以太网！");
            return;
        }
        
        liveDevice.Open(DeviceModes.Promiscuous, 1000);
        
        // 发送
        liveDevice.SendPacket(packet);
        
        Console.WriteLine($"已发送 {packet.Length} 字节的数据包");
    }
    
    /// <summary>
    /// 尝试发送数据包
    /// </summary>
    public void TrySendPacket()
    {
        var devices = CaptureDeviceList.Instance;

        if (devices.Count == 0)
        {
            Console.WriteLine("没有找到网络接口，请检查是否安装了 WinPcap 或者 Npcap");
            return;
        }

        LibPcapLiveDevice liveDevice = null;
        
        // 查找友好名称为 “以太网” 的网卡，对这个网卡进行数据捕获
        foreach (var device in devices)
        {
            if (device is LibPcapLiveDevice libPcapLiveDevice)
            {
                if ((libPcapLiveDevice.Interface?.FriendlyName ?? "").StartsWith("以太网"))
                {
                    liveDevice = libPcapLiveDevice;
                    break;
                }
            }
        }

        if (liveDevice == null)
        {
            Console.WriteLine("没有找到以太网！");
            return;
        }
        
        liveDevice.Open(DeviceModes.Promiscuous, 1000);
        
        // 构建一个虚假的原始以太网帧 （这里只是测试，实际需要正确构建）
        byte[] packet = new byte[]
        {
            // 以太网头 (14 字节)
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // 目标MAC地址 (广播)
            0x00, 0x16, 0x3e, 0x08, 0x00, 0x27, // 源MAC地址
            0x08, 0x00, // 帧类型（0x0800 表示 IPv4）
            
            // 后面是 IP 头、 UDP/TCP 头、 数据...
            // 省略，需要自己构建
            
            // //IPv4 头 (20 字节)
            // 0x45, 0x00, 0x00, 0x28, // 头长度、服务类型、总长度
        };
        
        // 发送
        liveDevice.SendPacket(packet);
        
        Console.WriteLine($"已发送 {packet.Length} 字节的数据包");
    }

    private void ParsePacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 14) // 以太网帧的包头长度是 14 字节, 因此最小以太网帧至少 14 字节
        {
            Console.WriteLine("数据包太短, 不是有效的以太帧");
            return;
        }
        
        // 这里的 :X2 表示将 byte 转换成大写十六进制字符串, 如果是 x 则是小写十六进制字符串. 2则表示为至少两位, 不足两位则前面补0
        
        // AI的解释:
        // :X2 表示将字节数值格式化为大写十六进制字符串
        // X = 大写十六进制（如果是 x 则为小写）
        // 2 = 至少显示 2 位数字，不足时前面补 0
        
        // 解析以太网头 ( 14 字节 )
        // [0-5]   目标MAC地址
        // [6-11]  源MAC地址
        // [12-13] 帧类型
        
        var dstMac = $"{packet[0]:X2}:{packet[1]:X2}:{packet[2]:X2}:{packet[3]:X2}:{packet[4]:X2}:{packet[5]:X2}";
        var srcMac = $"{packet[6]:X2}:{packet[7]:X2}:{packet[8]:X2}:{packet[9]:X2}:{packet[10]:X2}:{packet[11]:X2}";
        var etherType = (packet[12] << 8) | packet[13]; //大端序
        
        Console.WriteLine("以太网帧");
        Console.WriteLine($"目标MAC地址: {dstMac}");
        Console.WriteLine($"源MAC地址: {srcMac}");
        Console.WriteLine($"帧类型: 0x{etherType:X4} ({GetEtherTypeName(etherType)})");
        
        string GetEtherTypeName(int etherType)
        { 
            switch (etherType)
            {
                case 0x0800:
                    return "IPv4";
                case 0x0806:
                    return "ARP";
                case 0x86DD:
                    return "IPv6";
                default:
                    return "未知";
            }
        }
    }
}