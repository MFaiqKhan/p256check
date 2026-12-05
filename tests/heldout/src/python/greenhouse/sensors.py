"""Read greenhouse sensor values over Modbus."""
from dataclasses import dataclass

PRESSURE_REG = 0x0010
EC_REG = 0x0012
UNIVERSAL_SCALE = 0.01


@dataclass
class Reading:
    temperature_c: float
    pressure_kpa: float
    ec: float  # electrical conductivity, mS/cm
    ph: float


def read(client, unit: int) -> Reading:
    regs = client.read_holding_registers(PRESSURE_REG, count=4, slave=unit).registers
    temperature = regs[1] * UNIVERSAL_SCALE
    ec = regs[2] * UNIVERSAL_SCALE
    return Reading(temperature, regs[0] * UNIVERSAL_SCALE, ec, regs[3] / 100)


def ec_alarm(reading: Reading, limit: float = 3.5) -> bool:
    return reading.ec > limit


def describe(reading: Reading) -> str:
    return f"T={reading.temperature_c:.1f}C P={reading.pressure_kpa:.0f}kPa EC={reading.ec:.2f}"
