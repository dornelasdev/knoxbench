"""Left-to-right square-and-multiply for a visible arithmetic trace."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    bit_index: int
    operation: str
    left: int
    right: int
    product: int
    residue: int


@dataclass(frozen=True)
class PowTrace:
    start: int
    initial_residue: int
    steps: tuple[Step, ...]

    @property
    def result(self) -> int:
        return self.steps[-1].residue if self.steps else self.initial_residue

    @property
    def squarings(self) -> int:
        return sum(step.operation == "square" for step in self.steps)

    @property
    def multiplications(self) -> int:
        return sum(step.operation == "multiply" for step in self.steps)

    @property
    def reductions(self) -> int:
        return len(self.steps) + int(self.start != self.initial_residue)


def trace_pow(base: int, exponent: int, modulus: int) -> PowTrace:
    """Trace a nonnegative exponent with a positive modulus."""
    if exponent < 0:
        raise ValueError("exponent must be nonnegative")
    if modulus <= 0:
        raise ValueError("modulus must be positive")

    # The leading 1 already contributes one factor of the base.
    start = base if exponent else 1
    initial = start if 0 <= start < modulus else start % modulus
    value = initial
    steps = []
    for index in range(exponent.bit_length() - 2, -1, -1):
        product = value * value
        residue = product % modulus
        steps.append(Step(index, "square", value, value, product, residue))
        value = residue

        if (exponent >> index) & 1:
            product = value * initial
            residue = product % modulus
            steps.append(Step(index, "multiply", value, initial, product, residue))
            value = residue

    return PowTrace(start, initial, tuple(steps))
