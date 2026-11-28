using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using VPSAssistant.Core;

static void Assert(bool condition, string message) { if (!condition) throw new Exception(message); }
static void Throws(Action action) { try { action(); } catch (ArgumentException) { return; } catch (InvalidOperationException) { return; } throw new Exception("Expected rejection"); }

byte[] blob = new byte[51];
BinaryPrimitives.WriteUInt32BigEndian(blob, 11);
Encoding.ASCII.GetBytes("ssh-ed25519").CopyTo(blob, 4);
BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(15), 32);
for (int i = 19; i < blob.Length; i++) blob[i] = (byte)i;
string key = Convert.ToBase64String(blob);
string output = $"# comment\n192.0.2.1 ssh-ed25519 {key}\n";
var candidate = SshManager.ParseHostKey("192.0.2.1", 2222, output);
Assert(candidate.Fingerprint == "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('='), "Fingerprint mismatch");
Assert(candidate.KnownHostsLine == $"[192.0.2.1]:2222 ssh-ed25519 {key}", "Incorrect known_hosts format");
Assert(SshManager.ParseHostKey("192.0.2.1", 22, output).KnownHostsLine.StartsWith("192.0.2.1 "), "Incorrect default port format");
Throws(() => SshManager.ParseHostKey("192.0.2.1", 22, "host ssh-ed25519 invalid!"));
Throws(() => SshManager.ParseHostKey("192.0.2.1", 22, "host ssh-rsa AAAA"));
Throws(() => SshManager.ParseHostKey("192.0.2.1", 22, $"host ssh-ed25519 {key}\nhost ssh-ed25519 AAAA"));
Throws(() => new SshEndpoint("-oProxyCommand=bad", 22, "ubuntu", "/missing").Validate());
Throws(() => new SshEndpoint("192.0.2.1", 0, "ubuntu", "/missing").Validate());
Throws(() => new SshEndpoint("192.0.2.1", 22, "-bad", "/missing").Validate());
Console.WriteLine("SSH key parsing and input validation tests passed.");

string tempDir = Path.Combine(Path.GetTempPath(), "vps-assistant-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(tempDir);
try
{
    string keyFile = Path.Combine(tempDir, "key");
    await File.WriteAllTextAsync(keyFile, "PRIVATE KEY CONTENT MUST NOT APPEAR IN PROFILE");
    string profilePath = Path.Combine(tempDir, "profile.json");
    var store = new ServerProfileStore(profilePath);
    Assert(await store.LoadAsync() is null, "Missing profile");
    var profile = new ServerProfile("192.0.2.1", 22, "ubuntu", keyFile);
    await store.SaveAsync(profile);
    Assert(await store.LoadAsync() == profile, "Profile roundtrip");
    Assert(!(await File.ReadAllTextAsync(profilePath)).Contains("PRIVATE KEY CONTENT"), "Private key contents leaked");
    await File.WriteAllTextAsync(profilePath, new string('x', 20000));
    try { await store.LoadAsync(); throw new Exception("Oversized profile accepted"); }
    catch (InvalidDataException) { }
}
finally { Directory.Delete(tempDir, true); }
Console.WriteLine("Server profile tests passed.");

// Test the trust decision in an isolated random endpoint; never alter an existing pin.
int testPort;
string pinPath;
do
{
    testPort = RandomNumberGenerator.GetInt32(1024, 65536);
    pinPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VPSAssistant", "hostkeys", $"192.0.2.251_{testPort}.known_hosts");
} while (File.Exists(pinPath));
var pinned = SshManager.ParseHostKey("192.0.2.251", testPort, output);
try
{
    Assert(!SshManager.IsPinned(pinned), "Unexpected existing pin");
    SshManager.Pin(pinned);
    Assert(SshManager.IsPinned(pinned), "Pin not persisted");
    blob[^1] ^= 1;
    var changed = SshManager.ParseHostKey("192.0.2.251", testPort, "host ssh-ed25519 " + Convert.ToBase64String(blob));
    Throws(() => SshManager.IsPinned(changed));
}
finally { if (File.Exists(pinPath)) File.Delete(pinPath); }
Console.WriteLine("Host key pinning tests passed.");
