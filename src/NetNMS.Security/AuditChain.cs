using System.Security.Cryptography;
using System.Text;

namespace NetNMS.Security;

public sealed record AuditRecord(
    long Sequence,
    DateTimeOffset CreatedUtc,
    string ActorId,
    string ActorIp,
    string SessionId,
    string Action,
    string Target,
    string Outcome,
    string PayloadSha256,
    string PreviousHmac,
    string EntryHmac);

/// <summary>
/// Immutable HMAC-SHA256 hash-chained audit record generator and verifier.
/// </summary>
public sealed class AuditChain : IDisposable
{
    public const string GenesisHmac = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly byte[] _hmacKey;
    private bool _disposed;

    public AuditChain(ReadOnlySpan<byte> hmacKey)
    {
        if (hmacKey.Length < 32)
        {
            throw new ArgumentException("Audit HMAC key must be at least 256 bits (32 bytes).", nameof(hmacKey));
        }

        _hmacKey = hmacKey.ToArray();
    }

    public AuditRecord CreateRecord(
        long sequence,
        DateTimeOffset createdUtc,
        string actorId,
        string actorIp,
        string sessionId,
        string action,
        string target,
        string outcome,
        string sanitizedPayloadJson,
        string previousHmac)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var payloadHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sanitizedPayloadJson)));
        var canonical = BuildCanonical(
            sequence, createdUtc, actorId, actorIp, sessionId, action, target, outcome, payloadHash, previousHmac);
        var entryHmac = ComputeHmacHex(canonical);

        return new AuditRecord(
            sequence,
            createdUtc.ToUniversalTime(),
            actorId,
            actorIp,
            sessionId,
            action,
            target,
            outcome,
            payloadHash,
            previousHmac,
            entryHmac);
    }

    public (bool IsValid, long? FailedSequence, string? Reason) Verify(IReadOnlyList<AuditRecord> records)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var expectedPrevious = GenesisHmac;
        long expectedSeq = 1;

        foreach (var record in records)
        {
            if (record.Sequence != expectedSeq)
            {
                return (false, record.Sequence, $"Sequence gap or reorder: expected {expectedSeq}, found {record.Sequence}.");
            }

            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(record.PreviousHmac),
                Encoding.ASCII.GetBytes(expectedPrevious)))
            {
                return (false, record.Sequence, "Previous HMAC link mismatch.");
            }

            var canonical = BuildCanonical(
                record.Sequence,
                record.CreatedUtc,
                record.ActorId,
                record.ActorIp,
                record.SessionId,
                record.Action,
                record.Target,
                record.Outcome,
                record.PayloadSha256,
                record.PreviousHmac);

            var recomputed = ComputeHmacHex(canonical);
            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(record.EntryHmac),
                Encoding.ASCII.GetBytes(recomputed)))
            {
                return (false, record.Sequence, "Entry HMAC mismatch (record tampered).");
            }

            expectedPrevious = record.EntryHmac;
            expectedSeq++;
        }

        return (true, null, null);
    }

    private string ComputeHmacHex(string canonical)
        => Convert.ToHexStringLower(HMACSHA256.HashData(_hmacKey, Encoding.UTF8.GetBytes(canonical)));

    private static string BuildCanonical(
        long sequence,
        DateTimeOffset createdUtc,
        string actorId,
        string actorIp,
        string sessionId,
        string action,
        string target,
        string outcome,
        string payloadSha256,
        string previousHmac)
        => string.Join(
            '|',
            previousHmac,
            sequence,
            createdUtc.ToUniversalTime().ToString("O"),
            actorId,
            actorIp,
            sessionId,
            action,
            target,
            outcome,
            payloadSha256);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_hmacKey);
        _disposed = true;
    }
}
