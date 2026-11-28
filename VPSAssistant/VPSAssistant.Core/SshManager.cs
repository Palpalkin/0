using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace VPSAssistant.Core;

public sealed record SshEndpoint(string Address, int Port, string User, string KeyPath)
{
    public void Validate()
    {
        if (!IPAddress.TryParse(Address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != Address)
            throw new ArgumentException("Введите IPv4-адрес сервера в обычном формате.");
        if (Port is < 1 or > 65535) throw new ArgumentException("Порт должен быть от 1 до 65535.");
        if (!Regex.IsMatch(User, "^[a-z_][a-z0-9_-]{0,31}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("Неверное имя пользователя Linux.");
        if (!Path.IsPathFullyQualified(KeyPath) || !File.Exists(KeyPath))
            throw new ArgumentException("Укажите существующий закрытый SSH-ключ с полным путём.");
    }
}

public sealed record HostKeyCandidate(string Address, int Port, string KeyBase64, string Fingerprint)
{
    public string KnownHostsLine => $"{(Port == 22 ? Address : $"[{Address}]:{Port}")} ssh-ed25519 {KeyBase64}";
}

public static class SshManager
{
    private static string OpenSsh(string name)
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH", name + ".exe");
        if (!File.Exists(path)) throw new InvalidOperationException($"Не найден Windows OpenSSH: {name}.exe.");
        return path;
    }

    public static HostKeyCandidate ParseHostKey(string address, int port, string output)
    {
        // ssh-keyscan output is untrusted. Reconstruct the host field ourselves and accept only one valid Ed25519 key.
        var keys = output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .Where(parts => parts.Length == 3 && parts[1] == "ssh-ed25519")
            .Select(parts => parts[2]).Distinct(StringComparer.Ordinal).ToArray();
        if (keys.Length != 1) throw new InvalidOperationException("Сервер не вернул ровно один ключ Ed25519.");
        byte[] blob;
        try { blob = Convert.FromBase64String(keys[0]); }
        catch (FormatException) { throw new InvalidOperationException("Сервер вернул некорректный SSH-ключ."); }
        // SSH wire format: string algorithm + string 32-byte public key.
        byte[] type = Encoding.ASCII.GetBytes("ssh-ed25519");
        if (blob.Length != 4 + type.Length + 4 + 32 || BinaryPrimitives.ReadUInt32BigEndian(blob) != type.Length ||
            !blob.AsSpan(4, type.Length).SequenceEqual(type) || BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(4 + type.Length)) != 32)
            throw new InvalidOperationException("Сервер вернул некорректный ключ Ed25519.");
        return new(address, port, Convert.ToBase64String(blob), "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('='));
    }

    public static async Task<HostKeyCandidate> ScanAsync(SshEndpoint endpoint, CancellationToken cancellationToken)
    {
        endpoint.Validate();
        var result = await RunAsync(OpenSsh("ssh-keyscan"), ["-T", "10", "-t", "ed25519", "-p", endpoint.Port.ToString(), endpoint.Address], cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException("Не удалось получить SSH-ключ сервера. Проверьте адрес, порт и доступность.");
        return ParseHostKey(endpoint.Address, endpoint.Port, result.Output);
    }

    private static string PinPath(HostKeyCandidate candidate)
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VPSAssistant", "hostkeys");
        return Path.Combine(dir, $"{candidate.Address}_{candidate.Port}.known_hosts");
    }

    public static bool IsPinned(HostKeyCandidate candidate)
    {
        var path = PinPath(candidate);
        if (!File.Exists(path)) return false;
        string stored = File.ReadAllText(path).Trim();
        if (!string.Equals(stored, candidate.KnownHostsLine, StringComparison.Ordinal))
            throw new InvalidOperationException("SSH-ключ сервера ИЗМЕНИЛСЯ. Подключение остановлено. Проверьте сервер и отпечаток у провайдера; не удаляйте старый ключ автоматически.");
        return true;
    }

    public static void Pin(HostKeyCandidate candidate)
    {
        string path = PinPath(candidate);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // CreateNew prevents replacing an existing trust decision, including a concurrent one.
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false));
        writer.WriteLine(candidate.KnownHostsLine);
    }

    public static async Task<string> CheckServerAsync(SshEndpoint endpoint, HostKeyCandidate candidate, CancellationToken cancellationToken)
    {
        endpoint.Validate();
        if (endpoint.Address != candidate.Address || endpoint.Port != candidate.Port || !IsPinned(candidate))
            throw new InvalidOperationException("Ключ сервера не подтверждён.");
        // No interactive prompts, no user configuration, agent forwarding or host-key updates.
        string knownHosts = PinPath(candidate);
        const string command = "LC_ALL=C; echo '=== OS ==='; cat /etc/os-release; echo '=== ARCH ==='; uname -m; echo '=== UPTIME ==='; uptime; echo '=== CPU ==='; nproc; echo '=== MEMORY ==='; free -m; echo '=== DISK ==='; df -h /; echo '=== NETWORK ==='; ip -brief address; echo '=== FIREWALL ==='; if command -v ufw >/dev/null; then systemctl is-active ufw || true; else echo unavailable; fi";
        string[] args = ["-F", "NUL", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", $"UserKnownHostsFile=\"{knownHosts}\"", "-o", "GlobalKnownHostsFile=NUL", "-o", "ConnectTimeout=10", "-i", endpoint.KeyPath, "-p", endpoint.Port.ToString(), $"{endpoint.User}@{endpoint.Address}", command];
        var result = await RunAsync(OpenSsh("ssh"), args, cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException("SSH-проверка не удалась: " + result.Error.Trim());
        return result.Output;
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(string executable, string[] args, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Не удалось запустить OpenSSH.");
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        try { await process.WaitForExitAsync(cancellationToken); }
        catch (OperationCanceledException) { try { process.Kill(true); } catch (InvalidOperationException) { } throw; }
        return (process.ExitCode, await output, await error);
    }
}
