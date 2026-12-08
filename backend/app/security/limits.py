import threading
import time
from collections import OrderedDict

from fastapi import HTTPException, Request
from redis import Redis
from redis.exceptions import RedisError

from app.core.config import settings
from app.security.auth import digest

_local: OrderedDict[str, tuple[int, int]] = OrderedDict()
_lock = threading.Lock()
_redis = Redis.from_url(settings().redis_url, socket_timeout=2) if settings().redis_url else None


def limit(key: str, maximum: int, seconds: int = 60):
    bucket = int(time.time()) // seconds
    name = f"pg:limit:{digest(key)}:{bucket}"
    if _redis:
        try:
            count = _redis.eval(
                "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n",
                1,
                name,
                seconds,
            )
        except RedisError:
            raise HTTPException(503, "Rate-limit service unavailable") from None
    else:
        with _lock:
            old_bucket, count = _local.get(key, (bucket, 0))
            count = count + 1 if old_bucket == bucket else 1
            _local[key] = (bucket, count)
            _local.move_to_end(key)
            while len(_local) > 10000:
                _local.popitem(last=False)
    if int(count) > maximum:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(seconds)})


def auth_limit(request: Request):
    limit("auth:" + (request.client.host if request.client else "unknown"), 30, 300)
