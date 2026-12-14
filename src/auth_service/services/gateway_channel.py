"""Telling chat-service's gateway to close a signed-out device's socket (ARCHITECTURE §5.1, §5.3).

The contract chat-service matches, in the Redis db shared by the services (SHARED_REDIS_URL, db 2):
  conn:<device_id>        the id of the gateway holding the device's socket (an opaque string),
                          written by that gateway; missing = the device isn't connected
  gateway:<gateway_id>    that gateway's pub/sub channel. Pub/sub ignores the db number, hence
                          the prefix
  {"type":"close_device","device_id":"<id>"}
                          the message (compact JSON): the gateway sends {"type":"signed_out"} to
                          the device and closes the socket

The names and the message live only here, so they change in one place, together with §5.3.

auth publishes only to the one holder of the device, never a broadcast. The gateway, on connect,
writes conn:<device_id> first and checks revoked:device:<id> second, while auth writes the revoked
key first and reads conn:<device_id> second: a device reconnecting at the moment it is signed out
is caught by one of the two.
"""

import json
import uuid
from typing import Literal

from redis.asyncio import Redis

CONN_KEY_PREFIX = "conn:"
CHANNEL_PREFIX = "gateway:"

PushResult = Literal["published", "no_receiver", "not_connected"]


def conn_key(device_id: uuid.UUID) -> str:
    return f"{CONN_KEY_PREFIX}{device_id}"


def channel(gateway_id: str) -> str:
    return f"{CHANNEL_PREFIX}{gateway_id}"


def close_device_message(device_id: uuid.UUID) -> str:
    return json.dumps({"type": "close_device", "device_id": str(device_id)}, separators=(",", ":"))


async def push_close_device(redis: Redis, device_id: uuid.UUID) -> PushResult:
    """Ask the gateway holding the device's socket to close it. Raises RedisError.

    published      the gateway's channel had a subscriber (PUBLISH returned >= 1)
    no_receiver    nobody listened (the gateway is gone; its conn: key expires on its own)
    not_connected  no conn: key, so no socket to close
    """
    gateway_id = await redis.get(conn_key(device_id))
    if gateway_id is None:
        return "not_connected"
    if isinstance(gateway_id, bytes):
        gateway_id = gateway_id.decode()
    receivers = await redis.publish(channel(gateway_id), close_device_message(device_id))
    return "published" if receivers >= 1 else "no_receiver"
