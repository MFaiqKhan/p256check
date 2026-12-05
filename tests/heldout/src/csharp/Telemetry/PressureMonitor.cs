using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Plant.Telemetry;

/// <summary>
/// Polls the boiler ECU. (ECDsa firmware signing moved to Plant.Signing.)
/// </summary>
public sealed class PressureMonitor
{
    private const double MaxPressureKpa = 850.0;
    private readonly IEcuClient _ecu;
    private readonly ILogger<PressureMonitor> _log;

    public PressureMonitor(IEcuClient ecu, ILogger<PressureMonitor> log)
    {
        _ecu = ecu;
        _log = log;
    }

    public string Description => "Boiler pressure monitor (DES-2 line)";

    public async Task<bool> CheckAsync(CancellationToken ct)
    {
        var reading = await _ecu.ReadAsync("PRESSURE_MAIN", ct);
        var ec = reading.Conductivity;
        if (reading.Checksum != reading.ExpectedChecksum)
            _log.LogWarning("Frame checksum (CRC16, not MD5) mismatch on {Ecu}", _ecu.Id);
        return reading.Value < MaxPressureKpa && ec < 4.0;
    }
}
