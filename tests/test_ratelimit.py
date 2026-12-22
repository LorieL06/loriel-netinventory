import asyncio
import time

import pytest

from netinv.ratelimit import RateLimiter


async def test_rate_is_enforced():
    limiter = RateLimiter(rate=40, burst=1)
    started = time.monotonic()
    for _ in range(11):
        await limiter.acquire()
    assert time.monotonic() - started >= 0.24


async def test_burst_is_served_immediately():
    limiter = RateLimiter(rate=5, burst=5)
    started = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
    assert time.monotonic() - started < 0.1


async def test_concurrent_callers_share_the_budget():
    limiter = RateLimiter(rate=50, burst=1)
    started = time.monotonic()
    await asyncio.gather(*(limiter.acquire() for _ in range(16)))
    assert time.monotonic() - started >= 0.28


def test_invalid_rate():
    with pytest.raises(ValueError):
        RateLimiter(rate=0)


def test_default_burst_scales_with_rate():
    assert RateLimiter(rate=10).capacity == 1
    assert RateLimiter(rate=400).capacity == 20
