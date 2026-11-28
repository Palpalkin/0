using System.Text.Json;
namespace VPSAssistant.Core;

// Only connection metadata is persisted: no private keys, passwords or tokens.
public sealed record ServerProfile(string Address, int Port, string User, string KeyPath);

public sealed class ServerProfileStore
{
    private readonly string path;
    public ServerProfileStore(string path) => this.path = Path.GetFullPath(path);
    public static ServerProfileStore Default() => new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VPSAssistant", "server-profile.json"));

    public async Task SaveAsync(ServerProfile profile, CancellationToken token = default)
    {
        new SshEndpoint(profile.Address, profile.Port, profile.User, profile.KeyPath).Validate();
        string directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        string temp = Path.Combine(directory, ".profile-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            await using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, true))
                await JsonSerializer.SerializeAsync(stream, profile, cancellationToken: token);
            token.ThrowIfCancellationRequested();
            File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    public async Task<ServerProfile?> LoadAsync(CancellationToken token = default)
    {
        if (!File.Exists(path)) return null;
        // Limit data read from a corrupted/untrusted profile.
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, true);
        if (stream.Length > 16384) throw new InvalidDataException("Файл профиля слишком велик.");
        var profile = await JsonSerializer.DeserializeAsync<ServerProfile>(stream, cancellationToken: token)
            ?? throw new InvalidDataException("Файл профиля пуст.");
        if (profile.Address is null || profile.User is null || profile.KeyPath is null)
            throw new InvalidDataException("Файл профиля повреждён.");
        // Validation is repeated when connecting; a missing key must not prevent displaying the saved profile.
        return profile;
    }
}
