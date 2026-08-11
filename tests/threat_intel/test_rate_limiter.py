import pytest

from src.threat_intel.rate_limiter import RateLimiter


class FakeClock:
    """Deterministic clock/sleep pair — advances only when `sleep` is called,
    so tests never actually wait in real time."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_allows_calls_up_to_max_without_sleeping():
    clock = FakeClock()
    limiter = RateLimiter(max_calls=3, period_seconds=60.0, sleep_fn=clock.sleep, time_fn=clock.time)

    for _ in range(3):
        limiter.wait()

    assert clock.sleeps == []


def test_blocks_when_limit_exceeded_within_window():
    clock = FakeClock()
    limiter = RateLimiter(max_calls=2, period_seconds=60.0, sleep_fn=clock.sleep, time_fn=clock.time)

    limiter.wait()
    limiter.wait()
    limiter.wait()  # 3rd call must wait for the window to free up

    assert clock.sleeps, "expected the limiter to sleep before allowing the 3rd call"
    assert clock.now >= 60.0


def test_old_calls_age_out_of_the_window():
    clock = FakeClock()
    limiter = RateLimiter(max_calls=1, period_seconds=10.0, sleep_fn=clock.sleep, time_fn=clock.time)

    limiter.wait()
    clock.now += 11  # advance past the window without sleeping
    limiter.wait()

    assert clock.sleeps == []  # second call should not have needed to block


def test_rejects_non_positive_max_calls():
    with pytest.raises(ValueError):
        RateLimiter(max_calls=0)


def test_backoff_sleep_uses_retry_after_when_given():
    clock = FakeClock()
    limiter = RateLimiter(max_calls=5, sleep_fn=clock.sleep, time_fn=clock.time)

    limiter.backoff_sleep(attempt=0, retry_after=5.0)

    assert clock.sleeps == [5.0]


def test_backoff_sleep_falls_back_to_exponential():
    clock = FakeClock()
    limiter = RateLimiter(max_calls=5, sleep_fn=clock.sleep, time_fn=clock.time)

    limiter.backoff_sleep(attempt=2, retry_after=None)

    assert clock.sleeps == [4.0]  # 2**2
