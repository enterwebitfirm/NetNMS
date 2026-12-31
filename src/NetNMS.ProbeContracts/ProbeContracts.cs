using NetNMS.Core;

namespace NetNMS.ProbeContracts;

/// <summary>
/// Outbound-only mTLS 1.3 remote probe enrollment and telemetry contracts (v2.0 ready).
/// </summary>
public sealed record ProbeEnrollmentRequest(
    string EnrollmentToken,
    string ProbeDisplayName,
    byte[] Pkcs10CsrDer);

public sealed record ProbeEnrollmentResponse(
    Guid ProbeId,
    byte[] SignedClientCertificateDer,
    byte[] CaCertificateDer,
    DateTimeOffset ExpiresUtc);

public sealed record ProbeTelemetryBatch(
    Guid ProbeId,
    DateTimeOffset SentUtc,
    IReadOnlyList<MetricSample> Samples);

public interface IProbeGateway
{
    Task<ProbeEnrollmentResponse> EnrollAsync(ProbeEnrollmentRequest request, CancellationToken cancellationToken = default);
    Task SubmitTelemetryAsync(ProbeTelemetryBatch batch, CancellationToken cancellationToken = default);
}
