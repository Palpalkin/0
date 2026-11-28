using System.Diagnostics;
namespace VPSAssistant.Core;

public static class SshKeyManager
{
    // A dedicated filename prevents touching existing default identities. Never read a private key.
    public static async Task<string> CreateUnencryptedAsync(CancellationToken cancellationToken)
    {
        string sshDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
        Directory.CreateDirectory(sshDir);
        string path = Path.Combine(sshDir, "vps_assistant_ed25519");
        if (File.Exists(path) || File.Exists(path + ".pub"))
            throw new InvalidOperationException("Ключ или его открытая часть уже существуют. Перезапись запрещена.");
        string exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH", "ssh-keygen.exe");
        if (!File.Exists(exe)) throw new InvalidOperationException("Не найден Windows OpenSSH ssh-keygen.");
        var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
        foreach (var arg in new[] { "-q", "-t", "ed25519", "-N", "", "-C", "vps-assistant", "-f", path }) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Не удалось запустить ssh-keygen.");
        // Closed input prevents an overwrite confirmation from being answered if a file appears concurrently.
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        try { await process.WaitForExitAsync(cancellationToken); }
        catch (OperationCanceledException) { try { process.Kill(true); } catch (InvalidOperationException) { } throw; }
        await stdout;
        if (process.ExitCode != 0) throw new InvalidOperationException("Ошибка ssh-keygen: " + await stderr);
        await stderr;
        return await File.ReadAllTextAsync(path + ".pub", cancellationToken);
    }
}
