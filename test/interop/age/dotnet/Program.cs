using System.Text.Json;
using Neotales.Age;

try
{
    var input = await Console.In.ReadToEndAsync();
    using var document = JsonDocument.Parse(input);
    var root = document.RootElement;
    var operation = root.GetProperty("op").GetString();
    if (operation == "test-control")
    {
        RunFailureControl(root.GetProperty("mode").GetString()!);
        return;
    }
    object result = operation switch
    {
        "key" => Success(CreateKey(root)),
        "probe-hybrid" => Success(ProbeHybridSupport()),
        "encrypt" => Success(Encrypt(
            CreateRecipient(root),
            Convert.FromBase64String(root.GetProperty("plaintext").GetString()!))),
        "decrypt" => Decrypt(
            CreateIdentity(root),
            Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!)),
        "pass-encrypt" => Success(Encrypt(
            AgeRecipient.FromPassphrase(root.GetProperty("passphrase").GetString()!, workFactor: 10),
            Convert.FromBase64String(root.GetProperty("plaintext").GetString()!))),
        "pass-decrypt" => Decrypt(
            AgeIdentity.FromPassphrase(root.GetProperty("passphrase").GetString()!),
            Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!)),
        _ => throw new ArgumentException("Unsupported bridge operation."),
    };
    Console.Out.WriteLine(JsonSerializer.Serialize(result));
}
catch (PlatformNotSupportedException exception)
{
    // Capability failures are explicit and secret-free; the test must fail, not skip.
    Console.Error.WriteLine($"PLATFORM_NOT_SUPPORTED: {exception.Message}");
    Environment.ExitCode = 78;
}
catch
{
    // Do not echo exception messages, request data, identities, or passphrases.
    Environment.ExitCode = 1;
}

static object CreateKey(JsonElement root)
{
    if (IsHybrid(root))
    {
        using var identity = MlKem768X25519AgeIdentity.Generate();
        return new { identity = identity.PrivateKey, recipient = identity.PublicKey };
    }

    var key = AgeKey.Create();
    return new { identity = key.PrivateKey, recipient = key.PublicKey };
}

static object Success(object value)
{
    return new { ok = true, value };
}

static object Rejection(string kind)
{
    return new { ok = false, error = new { kind } };
}

static object ProbeHybridSupport()
{
    using var identity = MlKem768X25519AgeIdentity.Generate();
    return new { supported = identity.Kind == "mlkem768x25519" };
}

static bool IsHybrid(JsonElement root)
{
    return root.TryGetProperty("kind", out var kind) &&
        string.Equals(kind.GetString(), "hybrid", StringComparison.Ordinal);
}

static AgeRecipient CreateRecipient(JsonElement root)
{
    var recipient = root.GetProperty("recipient").GetString()!;
    return IsHybrid(root)
        ? MlKem768X25519AgeRecipient.FromPublicKey(recipient)
        : AgeRecipient.FromPublicKey(recipient);
}

static AgeIdentity CreateIdentity(JsonElement root)
{
    var identity = root.GetProperty("identity").GetString()!;
    return IsHybrid(root)
        ? MlKem768X25519AgeIdentity.FromPrivateKey(identity)
        : AgeIdentity.FromPrivateKey(identity);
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
        try
        {
            AgeFile.Decrypt(input, output, [identity]);
            return Success(new { plaintext = Convert.ToBase64String(output.ToArray()) });
        }
        catch (AgeNoIdentityMatchException)
        {
            return Rejection("identity_mismatch");
        }
        catch (AgeException)
        {
            return Rejection("invalid_ciphertext");
        }
    }
}

static void RunFailureControl(string mode)
{
    switch (mode)
    {
        case "crash":
            Environment.Exit(73);
            return;
        case "timeout":
            Thread.Sleep(TimeSpan.FromSeconds(10));
            Console.Out.WriteLine(JsonSerializer.Serialize(Success(new { control = true })));
            return;
        case "invalid-json":
            Console.Out.WriteLine("not-json");
            return;
        case "missing-capability":
            Console.Out.WriteLine(JsonSerializer.Serialize(Rejection("unsupported")));
            return;
        case "unexpected-error":
            Console.Out.WriteLine(JsonSerializer.Serialize(Rejection("operation_failed")));
            return;
        default:
            Environment.Exit(74);
            return;
    }
}
