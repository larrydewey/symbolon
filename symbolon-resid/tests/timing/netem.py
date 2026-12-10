#!/usr/bin/env python3
"""A TCP proxy that adds a network's delay and rate, for timing runs
without root (tc netem needs it).

    netem.py LISTEN_PORT TARGET_HOST TARGET_PORT RTT_MS [JITTER_MS] [UP_KBIT] [DOWN_KBIT]

Each chunk read from one side reaches the other side RTT/2 (plus up to
JITTER ms, never reordered) later, after a token bucket at the rate given
for that direction (0 = unlimited). "Up" is client to server. The first
connection's handshake pays the delay too, as a real path does. Runs until
killed.
"""
import asyncio, random, sys, time

listen_port, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
one_way = float(sys.argv[4]) / 2000.0
jitter = float(sys.argv[5]) / 1000.0 if len(sys.argv) > 5 else 0.0
up = float(sys.argv[6]) * 1000 / 8 if len(sys.argv) > 6 else 0.0
down = float(sys.argv[7]) * 1000 / 8 if len(sys.argv) > 7 else 0.0


async def pump(reader, writer, rate):
    q = asyncio.Queue()
    last = 0.0
    free_at = 0.0

    async def deliver():
        while True:
            due, data = await q.get()
            if data is None:
                break
            wait = due - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            writer.write(data)
            await writer.drain()
        try:
            writer.write_eof()
        except Exception:
            pass

    task = asyncio.create_task(deliver())
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            now = time.monotonic()
            if rate > 0:
                free_at = max(free_at, now) + len(data) / rate
                sent = free_at
            else:
                sent = now
            due = max(sent + one_way + random.uniform(0, jitter), last)
            last = due
            await q.put((due, data))
    except Exception:
        pass
    await q.put((0, None))
    await task


async def handle(cr, cw):
    await asyncio.sleep(one_way * 2)  # the TCP handshake's round trip
    try:
        sr, sw = await asyncio.open_connection(host, port)
    except Exception:
        cw.close()
        return
    await asyncio.gather(pump(cr, sw, up), pump(sr, cw, down))
    for w in (cw, sw):
        try:
            w.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", listen_port)
    async with server:
        await server.serve_forever()

asyncio.run(main())
