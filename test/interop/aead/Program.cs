using System.Security.Cryptography;
using System.Text.Json;

internal sealed record Request(string Operation, string Key, string Nonce, string Aad, string Input);

internal static class Program
{
    private static int Main()
    {
        try
        {
            var request = JsonSerializer.Deserialize<Request>(Console.In.ReadToEnd(),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidOperationException("missing request");
            var key = Convert.FromHexString(request.Key);
            var nonce = Convert.FromHexString(request.Nonce);
            var aad = Convert.FromHexString(request.Aad);
            var input = Convert.FromHexString(request.Input);
            if (key.Length != 32 || nonce.Length != 12)
                throw new InvalidOperationException("invalid key or nonce length");
            using var cipher = new ChaCha20Poly1305(key);
            byte[] output;
            if (request.Operation == "encrypt")
            {
                output = new byte[input.Length + 16];
                cipher.Encrypt(nonce, input, output.AsSpan(0, input.Length),
                    output.AsSpan(input.Length, 16), aad);
            }
            else if (request.Operation == "decrypt")
            {
                if (input.Length < 16) throw new CryptographicException();
                output = new byte[input.Length - 16];
                try
                {
                    cipher.Decrypt(nonce, input.AsSpan(0, output.Length),
                        input.AsSpan(output.Length, 16), output, aad);
                }
                catch (AuthenticationTagMismatchException)
                {
                    Console.WriteLine("""{"status":"auth-rejected"}""");
                    return 0;
                }
            }
            else
            {
                throw new InvalidOperationException("unknown operation");
            }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                status = "ok",
                output = Convert.ToHexString(output).ToLowerInvariant(),
            }));
            return 0;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("peer operation failed");
            return 1;
        }
    }
}
