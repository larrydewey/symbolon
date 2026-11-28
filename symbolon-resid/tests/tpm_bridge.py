#!/usr/bin/env python3
"""A stand-in /dev/tpmrm0 backed by the IBM TPM 2.0 simulator, for tests.

    tpm_bridge.py serve SIMULATOR STATE_DIR DEV READY_FILE [MAX_TRIES RECOVERY_S]
    tpm_bridge.py da DEV          -> "counter max interval recovery"
    tpm_bridge.py reset DEV       -> the lockout counter back to 0

`serve` starts the simulator (ibmswtpm2's tpm_server, built by Resid's
tests/device/tpm-sim/build.sh) in STATE_DIR, powers it on, runs
TPM2_Startup and sets its dictionary-attack parameters (the lockout
hierarchy's empty password), then makes DEV a character device: the
slave side of a pseudo-terminal in raw mode, bind-mounted there (root
only; DEV must not exist, and is removed at the end). Each
command written to DEV goes to the simulator; its response is written
back in one piece, which the agent reads with one read() as it reads the
kernel's /dev/tpmrm0.

The kernel's resource manager flushes a client's transient objects and
sessions when it closes the device; here, before each command that loads
an object or starts a session, every transient object and session is
flushed instead (no chain the agent sends holds two).

The tests read TPM_PT_LOCKOUT_COUNTER through DEV with `da`, which is
what makes this bridge useful: the simulator counts failed
authorizations exactly as a TPM does.
"""
import os, socket, struct, subprocess, sys, termios, time, tty

TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002
ALLOC = {0x157, 0x131, 0x176, 0x191, 0x161}   # Load, CreatePrimary, StartAuthSession, CreateLoaded, ContextLoad


def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise IOError('simulator closed')
        b += c
    return b


class Sim:
    def __init__(self, port):
        self.cmd = socket.create_connection(('127.0.0.1', port))
        self.plat = socket.create_connection(('127.0.0.1', port + 1))

    def signal(self, s):
        self.plat.sendall(struct.pack('>I', s))
        recv_n(self.plat, 4)

    def send(self, cmd):
        self.cmd.sendall(struct.pack('>IBI', 8, 0, len(cmd)) + cmd)
        n = struct.unpack('>I', recv_n(self.cmd, 4))[0]
        r = recv_n(self.cmd, n)
        recv_n(self.cmd, 4)
        return r


def command(tag, cc, body):
    return struct.pack('>HII', tag, 10 + len(body), cc) + body


PW = struct.pack('>IHBH', 0x40000009, 0, 1, 0)   # TPM_RS_PW, empty nonce, continueSession, empty password


def with_pw(handles, params):
    return handles + struct.pack('>I', len(PW)) + PW + params


def rc(resp):
    return struct.unpack('>I', resp[6:10])[0]


def handles(sim, first):
    r = sim.send(command(TPM_ST_NO_SESSIONS, 0x17A, struct.pack('>III', 1, first, 64)))
    if rc(r) != 0:
        return []
    n = struct.unpack('>I', r[15:19])[0]
    return [struct.unpack('>I', r[19 + 4 * i:23 + 4 * i])[0] for i in range(n)]


def flush_all(sim):
    for first in (0x80000000, 0x02000000, 0x03000000):
        for h in handles(sim, first):
            if (h >> 24) == (first >> 24):
                sim.send(command(TPM_ST_NO_SESSIONS, 0x165, struct.pack('>I', h)))


def da_params(sim, max_tries, recovery):
    body = with_pw(struct.pack('>I', 0x4000000A), struct.pack('>III', max_tries, recovery, recovery))
    r = sim.send(command(TPM_ST_SESSIONS, 0x13A, body))
    if rc(r) != 0:
        raise SystemExit(f'DictionaryAttackParameters: 0x{rc(r):x}')


def serve(simulator, state, dev, ready, max_tries=10, recovery=600):
    os.makedirs(state, exist_ok=True)
    port = 23000 + (os.getpid() % 2000) * 2
    proc = subprocess.Popen([simulator, '-port', str(port)], cwd=state, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            sim = Sim(port)
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise SystemExit('the simulator did not start')
    sim.signal(1)
    sim.signal(11)
    sim.send(command(TPM_ST_NO_SESSIONS, 0x144, struct.pack('>H', 0)))
    da_params(sim, max_tries, recovery)
    m, s = os.openpty()
    tty.setraw(s)
    attrs = termios.tcgetattr(s)
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(s, termios.TCSANOW, attrs)
    if os.path.lexists(dev):
        raise SystemExit(f'{dev} exists: not replacing it')
    open(dev, 'w').close()
    subprocess.run(['mount', '--bind', os.ttyname(s), dev], check=True)
    open(ready, 'w').write(f'{port}\n')
    buf = b''
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        while True:
            buf += os.read(m, 8192)
            while len(buf) >= 10:
                n = struct.unpack('>I', buf[2:6])[0]
                if len(buf) < n:
                    break
                cmd, buf = buf[:n], buf[n:]
                if struct.unpack('>I', cmd[6:10])[0] in ALLOC:
                    flush_all(sim)
                os.write(m, sim.send(cmd))
    finally:
        proc.kill()
        subprocess.run(['umount', '-l', dev])
        os.unlink(dev)


def transact(dev, cmd):
    fd = os.open(dev, os.O_RDWR)
    try:
        os.write(fd, cmd)
        out = b''
        while len(out) < 10 or len(out) < struct.unpack('>I', out[2:6])[0]:
            out += os.read(fd, 4096)
        return out
    finally:
        os.close(fd)


def da(dev):
    r = transact(dev, command(TPM_ST_NO_SESSIONS, 0x17A, struct.pack('>III', 6, 0x20E, 4)))
    if rc(r) != 0:
        raise SystemExit(f'GetCapability: 0x{rc(r):x}')
    n = struct.unpack('>I', r[15:19])[0]
    props = {struct.unpack('>I', r[19 + 8 * i:23 + 8 * i])[0]: struct.unpack('>I', r[23 + 8 * i:27 + 8 * i])[0] for i in range(n)}
    print(props.get(0x20E), props.get(0x20F), props.get(0x210), props.get(0x211))


def reset(dev):
    r = transact(dev, command(TPM_ST_SESSIONS, 0x139, with_pw(struct.pack('>I', 0x4000000A), b'')))
    if rc(r) != 0:
        raise SystemExit(f'DictionaryAttackLockReset: 0x{rc(r):x}')


if __name__ == '__main__':
    a = sys.argv[1:]
    if a[0] == 'serve':
        serve(a[1], a[2], a[3], a[4], *(int(x) for x in a[5:7]))
    elif a[0] == 'da':
        da(a[1])
    elif a[0] == 'reset':
        reset(a[1])
