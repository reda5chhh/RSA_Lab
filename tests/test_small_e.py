from rsalab.attacks import small_e_root
from rsalab.core import encrypt, keygen, text_to_int


def test_recovers_the_message_when_the_cube_stays_below_n():
    key = keygen(512, e=3, seed=90)
    message = text_to_int("court")
    result = small_e_root(key.n, 3, encrypt(message, key.public))
    assert result.success and result.message == message and result.factors is None


def test_fails_when_the_message_wraps_around_n():
    key = keygen(256, e=3, seed=91)
    message = key.n // 2  # m^3 is far above n
    result = small_e_root(key.n, 3, encrypt(message, key.public))
    assert not result.success and "wrapped around n" in result.reason


def test_fails_on_a_normal_exponent():
    key = keygen(512, seed=92)
    assert not small_e_root(key.n, key.e, encrypt(12345, key.public)).success
