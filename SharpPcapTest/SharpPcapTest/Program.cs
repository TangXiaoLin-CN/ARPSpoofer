// See https://aka.ms/new-console-template for more information

using SharpPcapTest;


// ---
//     常用的 NuGet 包
//
//     <!-- 必需 -->
//     <PackageReference Include="SharpPcap" Version="6.3.0" />
//
//     <!-- 可选：简化数据包解析 -->
//     <PackageReference Include="PacketDotNet" Version="1.4.7" />
//
// ---

Console.WriteLine("你好，请输入命令：");
Console.WriteLine("PrintDevicesList            : 打印所有网络接口");
Console.WriteLine("TryCapturePacketAsync       : 尝试异步捕获以太网的数据包");
Console.WriteLine("TryCapturePacketSync        : 尝试同步捕获以太网的数据包");
Console.WriteLine("TrySendPacket               : 尝试发送一个虚假的测试数据包");
Console.WriteLine("TryParseCapturedPacketAsync : 尝试解析异步方式捕获的以太网的数据包");
Console.WriteLine("End : 结束 \n");


var phase1 = new Phase1();

while (true)
{
    var content = Console.ReadLine();

    if (content == "PrintDevicesList")
    { 
        phase1.PrintDevicesList();
    }
    else if (content == "TryCapturePacketAsync")
    {
        phase1.TryCapturePacketAsync();
    }
    else if (content == "TryCapturePacketSync")
    {
        phase1.TryCapturePacketSync();
    }
    else if (content == "TrySendPacket")
    {
        phase1.TrySendPacket();
    }
    else if (content == "TryParseCapturedPacketAsync")
    {
        phase1.TryCapturePacketAsync(Phase2.ParsePacket);
    }
    else if (content == "End")
    {
        break;
    }
}