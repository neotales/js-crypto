using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Neotales.Crypto;

// This executable is the independent .NET side of the interoperability test.
// Inputs, password, and plaintext are synthetic; no persisted vector is secret.
var password = Encoding.UTF8.GetBytes("public synthetic päss 🔐");
var metadata = new byte[] { 0, 1, 127, 128, 255 };
var gcm = new AesGcmEncryptionProvider(new AesGcmEncryptionProviderOptions { Key = password });
var cbc = AesCbcEncryptionProvider.Aes256();

byte[] Bytes(JsonElement root, string name) =>
    Convert.FromHexString(root.GetProperty(name).GetString()!);
void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
void Rejects(Action action, string message)
{
    try { action(); } catch (CryptographicException) { return; }
    throw new InvalidOperationException(message);
}

if (args.Length == 0 || args[0] == "write")
{
    var cases = new List<object>();
    foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33 })
    {
        var plain = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        cases.Add(new
        {
            length,
            plaintext = Convert.ToHexString(plain),
            gcm = Convert.ToHexString(gcm.Encrypt(plain)),
            cbc = Convert.ToHexString(cbc.Encrypt(plain, password, metadata))
        });
    }
    Console.WriteLine(JsonSerializer.Serialize(new { password = Convert.ToHexString(password), metadata = Convert.ToHexString(metadata), cases }));
}
else if (args[0] == "read")
{
    using var input = JsonDocument.Parse(Console.In.ReadToEnd());
    foreach (var item in input.RootElement.GetProperty("cases").EnumerateArray())
    {
        var plain = Bytes(item, "plaintext");
        Assert(gcm.Decrypt(Bytes(item, "gcm")).SequenceEqual(plain), "GCM plaintext mismatch");
        Assert(cbc.Decrypt(Bytes(item, "cbc"), password, out var actualMetadata).SequenceEqual(plain), "CBC plaintext mismatch");
        Assert(actualMetadata.SequenceEqual(metadata), "CBC metadata mismatch");
    }
    var first = input.RootElement.GetProperty("cases")[0];
    var gcmBlob = Bytes(first, "gcm");
    Rejects(() => new AesGcmEncryptionProvider(new AesGcmEncryptionProviderOptions { Key = Encoding.UTF8.GetBytes("wrong synthetic password") }).Decrypt(gcmBlob), "GCM accepted wrong password");
    gcmBlob[^1] ^= 1;
    Rejects(() => gcm.Decrypt(gcmBlob), "GCM accepted tampering");
    var cbcBlob = Bytes(first, "cbc");
    Rejects(() => cbc.Decrypt(cbcBlob, Encoding.UTF8.GetBytes("wrong synthetic password"), out _), "CBC accepted wrong password");
    cbcBlob[^1] ^= 1;
    Rejects(() => cbc.Decrypt(cbcBlob, password, out _), "CBC accepted tampering");
    Console.WriteLine(" .NET independently opened JS GCM/CBC cases; wrong-password and tamper rejection passed.");
}
else throw new ArgumentException("Expected write or read");
