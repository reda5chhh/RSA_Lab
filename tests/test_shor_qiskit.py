"""Tests for the gate-level Shor circuit simulated with Qiskit Aer."""

import numpy as np
import pytest
from qiskit.circuit.library import QFTGate
from qiskit.quantum_info import Operator

from rsalab.attacks.shor_qiskit import (
    controlled_modular_multiplication,
    factor_with_circuit,
    inverse_qft,
    order_finding_circuit,
    sample_measurements,
)


def test_multiplication_block_is_a_unitary_permutation() -> None:
    matrix = Operator(controlled_modular_multiplication(7, 15, 4)).data
    assert np.allclose(matrix @ matrix.conj().T, np.eye(32))
    assert set(np.unique(matrix.real)) == {0.0, 1.0}


def test_multiplication_block_maps_w_to_cw_mod_n_only_when_control_is_set() -> None:
    matrix = Operator(controlled_modular_multiplication(7, 15, 4)).data.real
    for w in range(16):
        assert matrix[(w << 1), (w << 1)] == 1  # control 0: unchanged
        expected = 7 * w % 15 if w < 15 else w
        assert matrix[(expected << 1) | 1, (w << 1) | 1] == 1


def test_hand_written_inverse_qft_matches_qiskit() -> None:
    assert Operator(inverse_qft(5)).equiv(Operator(QFTGate(5)).adjoint())


def test_circuit_for_15_uses_twelve_qubits() -> None:
    circuit = order_finding_circuit(7, 15)
    assert circuit.num_qubits == 12
    assert circuit.num_clbits == 8


def test_measurements_of_7_mod_15_are_multiples_of_q_over_r() -> None:
    counts = sample_measurements(7, 15, shots=2000, seed=1)
    assert set(counts) == {0, 64, 128, 192}  # Q = 256, r = 4
    assert all(400 < c < 600 for c in counts.values())  # about 1/4 each


def test_sampling_is_reproducible() -> None:
    assert sample_measurements(2, 21, 200, seed=3) == sample_measurements(2, 21, 200, seed=3)


@pytest.mark.parametrize(("n", "a", "factors"), [(15, 7, (3, 5)), (15, 2, (3, 5)), (21, 2, (3, 7)), (33, 5, (3, 11))])
def test_circuit_factors_small_semiprimes(n: int, a: int, factors: tuple[int, int]) -> None:
    assert factor_with_circuit(n, a, shots=100, seed=1) == factors


def test_bad_base_is_reported() -> None:
    # 14 = -1 mod 15 has order 2 and 14^1 = -1: the base gives no factor.
    assert factor_with_circuit(15, 14, shots=100, seed=1) is None
