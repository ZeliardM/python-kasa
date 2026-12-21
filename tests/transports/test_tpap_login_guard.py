"""The TPAP login guard never spends a device's lockout attempts for nothing."""

from __future__ import annotations

import pytest
from pytest_mock import MockerFixture

from kasa.credentials import Credentials
from kasa.exceptions import (
    AuthenticationError,
    DeviceError,
    KasaException,
    SmartErrorCode,
)
from kasa.protocols.smartprotocol import SmartProtocol
from kasa.transports import tpaptransport
from kasa.transports.tpaptransport import _LoginGuard

from .test_tpaptransport import (
    CREDENTIALS,
    MOCK_USER,
    MockTpapDevice,
    _patch,
    _transport,
)

WRONG = Credentials(MOCK_USER, "wrong_pwd")


class _Clock:
    def __init__(self, mocker: MockerFixture) -> None:
        self.now = 1000.0
        mocker.patch.object(tpaptransport.time, "monotonic", side_effect=self._get)

    def _get(self) -> float:
        return self.now


@pytest.fixture
def clock(mocker: MockerFixture) -> _Clock:
    return _Clock(mocker)


async def test_wrong_password_is_proven_once(mocker: MockerFixture) -> None:
    """New transports and repeated handshakes don't send the proof again."""
    device = _patch(mocker, MockTpapDevice())

    for _ in range(10):
        transport = _transport(device=device, credentials=WRONG)
        with pytest.raises(AuthenticationError):
            await transport.perform_handshake()

    assert device.calls["pake_share"] == 1
    assert device.failed_attempts == 1


async def test_protocol_retries_and_module_queries_send_one_proof(
    mocker: MockerFixture,
) -> None:
    """The update path that queries each module on its own after an error."""
    device = _patch(mocker, MockTpapDevice())
    protocol = SmartProtocol(transport=_transport(device=device, credentials=WRONG))

    for method in ["get_device_info", "get_device_time", "get_device_usage"] * 5:
        with pytest.raises(AuthenticationError):
            await protocol.query({method: None})

    assert device.calls["pake_share"] == 1


async def test_corrected_password_logs_in_at_once(mocker: MockerFixture) -> None:
    device = _patch(mocker, MockTpapDevice())
    with pytest.raises(AuthenticationError):
        await _transport(device=device, credentials=WRONG).perform_handshake()

    transport = _transport(device=device, credentials=CREDENTIALS)
    await transport.perform_handshake()

    assert transport._encryption_session is not None
    assert device.calls["pake_share"] == 2


async def test_rejection_expires(mocker: MockerFixture, clock: _Clock) -> None:
    device = _patch(mocker, MockTpapDevice())
    with pytest.raises(AuthenticationError):
        await _transport(device=device, credentials=WRONG).perform_handshake()

    clock.now += _LoginGuard.REJECTED_SECONDS - 1
    with pytest.raises(AuthenticationError, match="rejected these credentials"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    assert device.calls["pake_share"] == 1

    clock.now += 2
    with pytest.raises(AuthenticationError, match="STAT_ACCESS_ERROR"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    assert device.calls["pake_share"] == 2


async def test_rejection_is_per_host(mocker: MockerFixture) -> None:
    device = _patch(mocker, MockTpapDevice())
    with pytest.raises(AuthenticationError):
        await _transport(device=device, credentials=WRONG).perform_handshake()

    key = _LoginGuard.key("192.0.2.9", MOCK_USER, "wrong_pwd")
    _LoginGuard.check(key)  # another host is not refused


async def test_last_attempts_are_never_spent(mocker: MockerFixture) -> None:
    """At three or fewer attempts left, the guard stops like a rejection."""
    device = _patch(mocker, MockTpapDevice())
    device.failed_attempts = 11  # the next failure leaves 3

    with pytest.raises(AuthenticationError, match="only 3 login attempts left"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    with pytest.raises(AuthenticationError, match="rejected these credentials"):
        await _transport(device=device, credentials=WRONG).perform_handshake()

    assert device.failed_attempts == 12
    assert device.calls["pake_share"] == 1


async def test_locked_device_is_left_alone(
    mocker: MockerFixture, clock: _Clock
) -> None:
    locked = {
        "error_code": SmartErrorCode.STAT_ACCESS_ERROR.value,
        "error_info": {"lockedMinute": 30, "failedAttempts": 15, "remainAttempts": 0},
    }
    device = _patch(mocker, MockTpapDevice(replies={"pake_share": locked}))

    with pytest.raises(DeviceError) as first:
        await _transport(device=device).perform_handshake()
    assert first.value.error_code is SmartErrorCode.DEVICE_BLOCKED

    clock.now += 29 * 60
    with pytest.raises(DeviceError, match="locked for another"):
        await _transport(device=device).perform_handshake()
    assert device.calls["pake_share"] == 1

    clock.now += 2 * 60
    with pytest.raises(DeviceError):
        await _transport(device=device).perform_handshake()
    assert device.calls["pake_share"] == 2


async def test_other_share_errors_back_off(
    mocker: MockerFixture, clock: _Clock
) -> None:
    device = _patch(
        mocker,
        MockTpapDevice(replies={"pake_share": {"error_code": -40401}}),
    )

    with pytest.raises(DeviceError, match="SESSION_EXPIRED"):
        await _transport(device=device).perform_handshake()
    with pytest.raises(DeviceError, match="after 1 failed login"):
        await _transport(device=device).perform_handshake()
    assert device.calls["pake_share"] == 1

    clock.now += _LoginGuard.BACKOFF_BASE_SECONDS + 1
    with pytest.raises(DeviceError, match="SESSION_EXPIRED"):
        await _transport(device=device).perform_handshake()
    assert device.calls["pake_share"] == 2

    # The second wait is twice as long
    clock.now += _LoginGuard.BACKOFF_BASE_SECONDS + 1
    with pytest.raises(DeviceError, match="after 2 failed login"):
        await _transport(device=device).perform_handshake()
    assert device.calls["pake_share"] == 2


async def test_success_clears_backoff(mocker: MockerFixture, clock: _Clock) -> None:
    device = _patch(
        mocker,
        MockTpapDevice(replies={"pake_share": {"error_code": -40401}}),
    )
    with pytest.raises(DeviceError):
        await _transport(device=device).perform_handshake()

    device.replies.pop("pake_share")
    clock.now += _LoginGuard.BACKOFF_BASE_SECONDS + 1
    await _transport(device=device).perform_handshake()

    key = _LoginGuard.key("127.0.0.1", MOCK_USER, CREDENTIALS.password)
    assert key not in _LoginGuard._states


async def test_errors_before_the_proof_dont_count(mocker: MockerFixture) -> None:
    """A failed pake_register proves nothing, so it never blocks a retry."""
    device = _patch(
        mocker,
        MockTpapDevice(replies={"pake_register": {"error_code": -40401}}),
    )
    for _ in range(3):
        with pytest.raises(DeviceError):
            await _transport(device=device).perform_handshake()

    assert device.calls["pake_register"] == 3
    assert device.calls["pake_share"] == 0
    assert not _LoginGuard._states


async def test_unanswered_proof_backs_off(mocker: MockerFixture, clock: _Clock) -> None:
    """A pake_share without an answer may have been counted, so it backs off."""
    import aiohttp

    device = MockTpapDevice()

    async def post(url, **kwargs):
        response = await device.post(url, **kwargs)
        json_body = kwargs.get("json") or {}
        if json_body.get("params", {}).get("sub_method") == "pake_share":
            raise TimeoutError  # the device acted on it, its answer is lost
        return response

    mocker.patch.object(aiohttp.ClientSession, "post", side_effect=post)

    with pytest.raises(KasaException, match="sent no answer to pake_share"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    with pytest.raises(DeviceError, match="after 1 failed login"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    assert device.calls["pake_share"] == 1

    clock.now += _LoginGuard.BACKOFF_BASE_SECONDS + 1
    with pytest.raises(KasaException, match="sent no answer to pake_share"):
        await _transport(device=device, credentials=WRONG).perform_handshake()
    assert device.calls["pake_share"] == 2
