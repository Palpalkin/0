using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace VPSAssistant.Core;

public static class ComputerDiagnostics
{
    public static string Check()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var drive = new DriveInfo(Path.GetPathRoot(home)!);
        var ssh = Path.Combine(system, "OpenSSH", "ssh.exe");
        var keygen = Path.Combine(system, "OpenSSH", "ssh-keygen.exe");
        return $"ОС: {RuntimeInformation.OSDescription}\nАрхитектура: {RuntimeInformation.OSArchitecture}\n" +
               $"OpenSSH: {(File.Exists(ssh) && File.Exists(keygen) ? "найден" : "не найден")}\n" +
               $"PowerShell: {(File.Exists(Path.Combine(system, "WindowsPowerShell", "v1.0", "powershell.exe")) ? "найден" : "не найден")}\n" +
               $"Сеть (наличие интерфейса, не проверка интернета): {(NetworkInterface.GetIsNetworkAvailable() ? "доступна" : "нет")}\n" +
               $"Свободно на диске пользователя: {drive.AvailableFreeSpace / 1024 / 1024 / 1024} ГБ\n" +
               $"Claude Desktop: {ClaudeLocator.Find() ?? "не найден в известных папках"}";
    }
}

public static class ClaudeLocator
{
    public static string? Find()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string[] paths = [Path.Combine(local, "Programs", "Claude", "Claude.exe"), Path.Combine(local, "Claude", "Claude.exe")];
        return paths.FirstOrDefault(File.Exists);
    }
}
