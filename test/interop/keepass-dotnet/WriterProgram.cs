using System.Buffers.Binary;
using Neotales.KeePass;

const int MaxFrameBytes = 1024 * 1024;
const string Marker = "harmless-kdbx-marker-a84d";
const string FixturePassword = "harmless-kdbx-marker-a84d";
static byte[] GetAttachmentBytes() => [0x11, 0x80, 0x22, 0x00, 0x33];

static (KdbxOuterCipher Cipher, KdbxKdf Kdf, KdbxArgon2Variant? Variant, string Name)[] GetProfiles() =>
[
    (KdbxOuterCipher.Aes, KdbxKdf.Aes, null, "AES-CBC/AES-KDF"),
    (KdbxOuterCipher.Aes, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2d, "AES-CBC/Argon2d"),
    (KdbxOuterCipher.Aes, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2id, "AES-CBC/Argon2id"),
    (KdbxOuterCipher.ChaCha20, KdbxKdf.Aes, null, "ChaCha20/AES-KDF"),
    (KdbxOuterCipher.ChaCha20, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2d, "ChaCha20/Argon2d"),
    (KdbxOuterCipher.ChaCha20, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2id, "ChaCha20/Argon2id"),
];

static KeePassDatabase CreateFixture()
{
    var database = new KeePassDatabase();
    database.Meta.DatabaseName = "synthetic-kdbx-interop";
    database.Meta.HistoryMaxItems = -1;
    var group = database.AddGroup("synthetic-nested-group");
    var entry = group.AddEntry("synthetic-entry");
    entry.UserName = "synthetic-user";
    entry.Set("Password", ProtectedValue.FromText(Marker, isProtected: true));
    entry.Url = "https://synthetic.invalid/marker";
    entry.Set("Notes", "Synthetic-only integration fixture.");
    entry.Set("fixture-marker", "field-marker-51c2");
    database.BinaryPool.Add(GetAttachmentBytes());
    entry.AddAttachmentReference("dummy-marker.bin", database.BinaryPool.Records.Count - 1);
    return database;
}

static KdbxWriteOptions OptionsFor(
    KdbxOuterCipher cipher,
    KdbxKdf kdf,
    KdbxArgon2Variant? variant)
{
    return new KdbxWriteOptions
    {
        Cipher = cipher,
        Compression = KdbxCompression.None,
        Kdf = kdf,
        AesKdfRounds = 8,
        Argon2 = variant is null
            ? null
            : new KdbxArgon2Options
            {
                Variant = variant.Value,
                MemoryKiB = 8 * 1024,
                Iterations = 1,
                Parallelism = 1,
            },
    };
}

static async Task WriteFixtureAsync(
    Stream output,
    int ordinal,
    (KdbxOuterCipher Cipher, KdbxKdf Kdf, KdbxArgon2Variant? Variant, string Name) profile)
{
    using var database = CreateFixture();
    using var bytes = new MemoryStream();
    await KdbxFile.SaveAsync(
        database,
        bytes,
        FixturePassword.AsMemory(),
        OptionsFor(profile.Cipher, profile.Kdf, profile.Variant));
    if (bytes.Length is 0 or > MaxFrameBytes)
        throw new InvalidDataException($"Profile {ordinal} ({profile.Name}) exceeded the fixture bound.");
    var prefix = new byte[4];
    BinaryPrimitives.WriteUInt32LittleEndian(prefix, checked((uint)bytes.Length));
    await output.WriteAsync(new byte[] { (byte)ordinal });
    await output.WriteAsync(prefix);
    await output.WriteAsync(bytes.GetBuffer().AsMemory(0, checked((int)bytes.Length)));
    await output.FlushAsync();
}

static async Task<int> MainAsync()
{
    var profiles = GetProfiles();
    var output = Console.OpenStandardOutput();
    for (var ordinal = 0; ordinal < profiles.Length; ordinal++)
        await WriteFixtureAsync(output, ordinal, profiles[ordinal]);
    return 0;
}

try
{
    return await MainAsync();
}
catch
{
    Console.Error.WriteLine("Synthetic .NET KDBX bridge failed.");
    return 1;
}
