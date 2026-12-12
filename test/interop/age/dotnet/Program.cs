using System.Text.Json;
using Neotales.Age;

try
{
    var input = await Console.In.ReadToEndAsync();
    using var document = JsonDocument.Parse(input);
    var root = document.RootElement;
    var operation = root.GetProperty("op").GetString();
    object result = operation switch
    {
        "key" => CreateKey(),
        "encrypt" => Encrypt(
            AgeRecipient.FromPublicKey(root.GetProperty("recipient").GetString()!),
            Convert.FromBase64String(root.GetProperty("plaintext").GetString()!)),
        "decrypt" => Decrypt(
            AgeIdentity.FromPrivateKey(root.GetProperty("identity").GetString()!),
            Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!)),
        "pass-encrypt" => Encrypt(
            AgeRecipient.FromPassphrase(root.GetProperty("passphrase").GetString()!, workFactor: 10),
            Convert.FromBase64String(root.GetProperty("plaintext").GetString()!)),
        "pass-decrypt" => Decrypt(
            AgeIdentity.FromPassphrase(root.GetProperty("passphrase").GetString()!),
            Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!)),
        _ => throw new ArgumentException("Unsupported bridge operation."),
    };
    Console.Out.Write(JsonSerializer.Serialize(result));
}
catch
{
    // Do not echo exception messages, request data, identities, or passphrases.
    Environment.ExitCode = 1;
}

static object CreateKey()
{
    var key = AgeKey.Create();
    return new { identity = key.PrivateKey, recipient = key.PublicKey };
}

static object Encrypt(AgeRecipient recipient, byte[] plaintext)
{
    using (recipient)
    using (var input = new MemoryStream(plaintext))
    using (var output = new MemoryStream())
    {
        AgeFile.Encrypt(input, output, [recipient]);
        return new { ciphertext = Convert.ToBase64String(output.ToArray()) };
    }
}

static object Decrypt(AgeIdentity identity, byte[] ciphertext)
{
    using (identity)
    using (var input = new MemoryStream(ciphertext))
    using (var output = new MemoryStream())
    {
        AgeFile.Decrypt(input, output, [identity]);
        return new { plaintext = Convert.ToBase64String(output.ToArray()) };
    }
}
