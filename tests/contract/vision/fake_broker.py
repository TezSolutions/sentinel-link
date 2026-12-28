"""Minimal MQTT 3.1.1 stub for the contract container only (TEZ-660): answers CONNECT, SUBSCRIBE, PINGREQ; drops PUBLISH.
Enough for sentinel_link's config flow and its client to connect. Never shipped."""
import asyncio


async def read_packet(r):
    h = (await r.readexactly(1))[0]
    mult, n = 1, 0
    while True:
        b = (await r.readexactly(1))[0]
        n += (b & 127) * mult
        mult *= 128
        if not b & 128:
            break
    return h, await r.readexactly(n)


async def client(r, w):
    try:
        while True:
            h, body = await read_packet(r)
            t = h >> 4
            if t == 1:
                w.write(b"\x20\x02\x00\x00")                           # CONNACK accepted
            elif t == 8:
                pid, n = body[:2], 0
                i = 2
                while i < len(body):
                    ln = int.from_bytes(body[i:i + 2], "big"); i += 2 + ln + 1; n += 1
                w.write(bytes([0x90, 2 + n]) + pid + b"\x00" * n)     # SUBACK qos 0
            elif t == 10:
                w.write(bytes([0xB0, 2]) + body[:2])                   # UNSUBACK
            elif t == 12:
                w.write(b"\xd0\x00")                                   # PINGRESP
            elif t == 3 and (h >> 1) & 3:
                topic_len = int.from_bytes(body[:2], "big")
                w.write(bytes([0x40, 2]) + body[2 + topic_len:4 + topic_len])  # PUBACK
            elif t == 14:
                break
            await w.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        w.close()


async def main():
    srv = await asyncio.start_server(client, "127.0.0.1", 1883)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
