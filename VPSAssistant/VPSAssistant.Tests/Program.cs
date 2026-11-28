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
