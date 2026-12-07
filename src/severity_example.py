"""Example of normalizing a severity label with ShadeGuard's supported values."""

from shadeguard.adapters import SEVERITIES


def normalize_severity(value: str) -> str:
    """Return a supported severity label or UNKNOWN."""
    label = value.strip().upper()
    return label if label in SEVERITIES else "UNKNOWN"


if __name__ == "__main__":
    print(normalize_severity(" high "))
