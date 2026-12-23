#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Runs the checks of tools/xdp/virtio.py on virtio_net, the network card of most virtual machines.

It boots Ubuntu's kernels in QEMU, which emulates the processor, so it needs no /dev/kvm. A guest has pairs of cards, and a bridge
joins each pair on our side. So both ends of a wire are virtio_net, and QEMU filters Ethernet addresses as a real card does. All
devices are in a network namespace of their own, so nothing here can reach a card of this machine.

Usage: tools/xdp/vm.py [--kernel VERSION[,VERSION]] [--all] [--keep-log FILE] [WORD ...]
  VERSION  one of Ubuntu's, such as 6.8.0-163, or `all`. Without it, the newest one below.
  --all    also runs what takes long, or says little that the others don't.
  WORD     runs only the checks whose names have one of the words.

It needs root, Ubuntu 24.04 with its archive, clang, and the packages in TOOLS. Kernels come by apt, which checks their signatures,
and are kept in $XDP_VM_CACHE (without it, in ~/.cache/rattle-network-vm). Build the programs first:
  bazel build //examples/shared //drivers/xdp/echo
or name another folder that has them in $XDP_BUILT. A pass took three to four minutes for each kernel, on four processors that were
busy with other work. The times that it shows are those of an emulator, and say nothing about speed.

A line with `known` is a failure that we know the reason of. It doesn't count, so read those lines too.
"""

import argparse
import glob
import json
import os
import re
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../.."))
TOOLS = {"qemu-system-x86_64": "qemu-system-x86", "busybox": "busybox-static", "clang": "clang", "cc": "gcc", "ip": "iproute2",
         "tc": "iproute2", "ethtool": "ethtool", "ping": "iputils-ping", "unshare": "util-linux", "pgrep": "procps"}
KERNELS = ("6.8.0-163", "6.11.0-29", "6.14.0-37", "6.17.0-42", "7.0.0-56")
MODULES = ("veth", "cls_bpf", "sch_ingress", "llc", "stp", "bridge", "ifb", "garp", "mrp", "8021q")
PROCESSORS = 2
# The pairs of cards: a name, how many pairs of queues each card has, and other options of the device.
PAIRS = {
    "x": (PROCESSORS, ""),  # As many as processors, which is usual
    "r": (2 * PROCESSORS, ",rss=on"),  # With a table that says which queue gets what
    "m": (2 * PROCESSORS, ""),  # Enough for the queues that XDP would like for itself
    "o": (1, ",ctrl_guest_offloads=off"),  # The host can't be told to stop leaving checksums and segments to the card
    "b": (1, ",mrg_rxbuf=off"),  # Segments of 64 KB, but no mergeable buffers: Linux has no XDP then
    "q": (1, ",mrg_rxbuf=off,host_mtu=9000,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,guest_uso4=off,guest_uso6=off"),  # The same for its MTU
    "p": (1, ",guest_csum=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,guest_uso4=off,guest_uso6=off,mrg_rxbuf=off"),
}
MOST_SECONDS = 1200
BUILT = os.environ.get("XDP_BUILT") or f"{ROOT}/bazel-bin"


def run(command, **options):
    done = subprocess.run(command if isinstance(command, list) else command.split(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)
    if done.returncode:
        sys.exit(f"vm: {command}: {done.stdout.strip()}")
    return done.stdout


# ---- The kernel, from Ubuntu's archive


def kernel(version, cache):
    """The files of a kernel's packages that we need, in a directory."""
    place = os.path.join(cache, version)
    if os.path.exists(f"{place}/done"):
        return place
    os.makedirs(cache, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as work:
        os.chmod(work, 0o755)
        names = [f"linux-image-unsigned-{version}-generic", f"linux-modules-{version}-generic"]
        # apt compares each file with the archive's signed list. It must not go on without a signature.
        run(["apt-get", "-q", "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
             "-o", "APT::Sandbox::User=root", "download", *names], cwd=work)
        made = os.path.join(work, "made")
        os.makedirs(made)
        for package in glob.glob(f"{work}/*.deb"):
            unpack = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", package], stdout=subprocess.PIPE)
            wanted = ["./boot/vmlinuz-*"] if "linux-image" in package else ["./boot/config-*", *(f"*/{it}.ko.zst" for it in MODULES)]
            subprocess.run(["tar", "-x", "-C", made, "--no-same-owner", "--transform", "s|.*/||", "--show-transformed-names", "--wildcards", "-f", "-", *wanted],
                           stdin=unpack.stdout, stderr=subprocess.DEVNULL)
            if unpack.wait() not in (0, -signal.SIGPIPE):
                sys.exit(f"vm: {package} can't be unpacked")
        open(f"{made}/version", "w").write(" ".join(sorted(os.path.basename(it) for it in glob.glob(f"{work}/*.deb"))))
        open(f"{made}/done", "w").close()
        if not glob.glob(f"{made}/vmlinuz-*") or not os.path.exists(f"{made}/veth.ko.zst"):
            sys.exit(f"vm: the packages of {version} lack something")
        os.rename(made, place)
    return place


# ---- The guest's files


class Archive:
    """A cpio archive in the form that Linux unpacks (Documentation/driver-api/early-userspace/buffer-format.rst)."""

    def __init__(self, path):
        self.file, self.seen, self.count = open(path, "wb"), set(), 0

    def entry(self, name, mode, data=b"", device=(0, 0)):
        self.count += 1
        raw = name.encode() + b"\0"
        fields = [self.count, mode, 0, 0, 1, 0, len(data), 0, 0, *device, len(raw), 0]
        head = b"070701" + b"".join(b"%08X" % it for it in fields) + raw
        self.file.write(head + b"\0" * (-len(head) % 4) + data + b"\0" * (-len(data) % 4))

    def directory(self, name):
        name = name.strip("/")
        if name and name not in self.seen:
            self.directory(os.path.dirname(name))
            self.seen.add(name)
            self.entry(name, 0o040755)

    def put(self, name, data, mode=0o755):
        name = name.strip("/")
        if name not in self.seen:
            self.directory(os.path.dirname(name))
            self.seen.add(name)
            self.entry(name, 0o100000 | mode, data)

    def link(self, name, to):
        name = name.strip("/")
        if name not in self.seen:
            self.directory(os.path.dirname(name))
            self.seen.add(name)
            self.entry(name, 0o120777, to.encode())

    def copy(self, path, name=None):
        """A file, and the libraries that it needs. All directories are real ones here, so links on the way are followed."""
        with open(path, "rb") as file:
            data = file.read()
        self.put(name or os.path.join(real(os.path.dirname(path)), os.path.basename(path)), data, os.stat(path).st_mode & 0o777)
        if data[:4] == b"\x7fELF":
            listed = subprocess.run(["ldd", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
            for library in re.findall(r"(/\S+) \(0x", listed):
                self.copy_once(library)

    def copy_once(self, path):
        if os.path.join(real(os.path.dirname(path)), os.path.basename(path)).strip("/") not in self.seen:
            self.copy(path)

    def end(self):
        self.entry("TRAILER!!!", 0)
        self.file.close()


def real(path):
    return os.path.realpath(path)


def base_files(path, work):
    """What is the same for all kernels: programs of this machine, Python, our own programs and the checks."""
    it = Archive(path)
    for name in ("bin", "sbin", "lib", "lib64"):
        if os.path.islink(f"/{name}"):
            it.link(name, os.readlink(f"/{name}"))
        else:
            it.directory(name)
    for name in ("dev", "proc", "sys", "tmp", "run", "etc"):
        it.directory(name)
    it.entry("dev/console", 0o020600, device=(5, 1))
    for tool in ("ip", "tc", "ethtool", "ping", "unshare", "pgrep"):
        it.copy(shutil.which(tool))
    it.copy(shutil.which("busybox"), "/usr/bin/busybox")
    for name in ("sh", "sleep", "mount", "true", "cat", "ls", "dmesg", "grep"):
        it.link(f"/usr/bin/{name}", "busybox")
    python = real(sys.executable)
    it.copy(python)
    it.link("/usr/bin/python3", python)
    library = real(sysconfig.get_path("stdlib"))
    for directory, below, files in os.walk(library):
        below[:] = [name for name in below if name not in ("test", "tests", "idlelib", "ensurepip", "site-packages", "dist-packages", "tkinter", "turtledemo", "lib2to3", "pydoc_data") and
                    not name.startswith("config-")]
        for name in files:
            it.copy(os.path.join(directory, name))
    it.put("/etc/passwd", b"root:x:0:0:root:/:/bin/sh\n", 0o644)
    for name in ("shared", "routes", "virtio"):
        it.copy(f"{HERE}/{name}.py", f"/rig/tools/xdp/{name}.py")
    it.copy(f"{HERE}/../multicast.py", "/rig/tools/multicast.py")
    for name in ("examples/shared/shared", "drivers/xdp/echo/echo"):
        if not os.path.exists(f"{BUILT}/{name}"):
            sys.exit(f"vm: {name} is missing: bazel build //examples/shared //drivers/xdp/echo")
        it.copy(f"{BUILT}/{name}", f"/rig/bazel-bin/{name}")
    for name in os.listdir(work):
        it.copy(f"{work}/{name}", f"/rig/made/{name}")
    it.put("/init", b"""#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mkdir -p /dev/shm
export PATH=/usr/bin:/usr/sbin:/usr/local/bin HOME=/ PYTHONDONTWRITEBYTECODE=1
/usr/bin/python3 /rig/tools/xdp/virtio.py < /dev/null
echo "@over $?"
echo o > /proc/sysrq-trigger
sleep 100
""".replace(b"mkdir -p", b"/usr/bin/busybox mkdir -p"))
    it.end()


def compile_all(work):
    cc = os.environ.get("CC", "cc")
    run(f"{cc} -D_GNU_SOURCE -O2 -Wall -Werror -o {work}/start {ROOT}/drivers/xdp/filter/start.c")
    for name in ("kernel", "echo"):
        run(f"{cc} -O2 -Wall -Werror -o {work}/{name} {HERE}/{name}.c", cwd=ROOT)
    for name, path in (("ours", f"{ROOT}/drivers/xdp/filter/ours.c"), ("loss", f"{HERE}/loss.c"), ("tail", f"{HERE}/tail.c")):
        run(f"clang -O2 -g -Wall -target bpf -I/usr/include/{os.uname().machine}-linux-gnu -c {path} -o {work}/{name}.o")


# ---- The guest


class Guest:
    def __init__(self, place, files, is_all, words, log):
        self.work, self.log, self.failed, self.is_over = os.path.dirname(files), log, False, False
        self.extra = os.path.join(self.work, "modules.cpio")
        more = Archive(self.extra)
        for path in sorted(glob.glob(f"{place}/*.ko.zst")):
            more.copy(path, f"/rig/modules/{os.path.basename(path)}")
        more.put("/rig/words", json.dumps([is_all, *words]).encode())
        more.end()
        whole = os.path.join(self.work, "initrd")
        with open(whole, "wb") as out:
            for part in (files, self.extra):  # Linux takes one after the other.
                with open(part, "rb") as file:
                    shutil.copyfileobj(file, out)
        command = ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none", "-machine", "pc", "-accel", "tcg,thread=multi", "-cpu", "max",
                   "-smp", str(PROCESSORS), "-m", "1024", "-kernel", glob.glob(f"{place}/vmlinuz-*")[0], "-initrd", whole,
                   "-append", "console=ttyS0 quiet panic=-1 mitigations=off", "-serial", "stdio", "-qmp", f"unix:{self.work}/qmp,server=on,wait=off"]
        slot = 4
        for name, (queues, options) in PAIRS.items():
            for end in (0, 1):
                card = f"{name}{end}"
                command += ["-netdev", f"tap,id=n{card},ifname={card},script=no,downscript=no,vhost=off" + (f",queues={queues}" if queues > 1 else ""),
                            "-device", f"virtio-net-pci,id={card},netdev=n{card},mac=02:00:00:00:{ord(name):02x}:0{end + 1},addr={slot:#x},romfile="
                            + (f",mq=on,vectors={2 * queues + 2}" if queues > 1 else "") + options]
                slot += 1
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.qmp = None

    def tell(self, command, **arguments):
        """Has QEMU do something to a card (QMP)."""
        if not self.qmp:
            s = socket.socket(socket.AF_UNIX)
            s.connect(f"{self.work}/qmp")
            self.qmp = s.makefile("rw")
            self.qmp.readline()
            self.tell("qmp_capabilities")
        self.qmp.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.qmp.flush()
        while "event" in (answer := json.loads(self.qmp.readline())):
            pass
        return answer

    def obey(self, words):
        """The guest asks for what only the outside can do."""
        if words[0] == "unplug":
            answer = self.tell("device_del", id=words[1])
        elif words[0] == "carrier":
            answer = self.tell("set_link", name=words[1], up=words[2] == "on")
        else:
            answer = "unknown"
        self.log.write(f"[{' '.join(words)[:60]}: {answer}]\n")

    def watch(self):
        until, rest = time.monotonic() + MOST_SECONDS, b""
        select = selectors.DefaultSelector()
        select.register(self.process.stdout, selectors.EVENT_READ)
        while time.monotonic() < until:
            if not select.select(1):
                continue
            piece = os.read(self.process.stdout.fileno(), 65536)
            if not piece:
                break
            *lines, rest = (rest + piece).split(b"\n")
            for line in lines:
                self.line(line.decode(errors="replace").rstrip("\r"))
        else:
            print("WRONG the guest takes too long")
        self.process.kill()
        self.process.wait()
        return self.is_over and not self.failed

    def line(self, line):
        self.log.write(line + "\n")
        self.log.flush()
        if line.startswith("@over "):
            self.is_over = True
            self.failed |= line != "@over 0"
        elif line.startswith("@"):
            self.obey(line[1:].split())
        elif re.match(r"ok |WRONG |skip |known |        ", line):
            self.failed |= line.startswith("WRONG")
            print(line, flush=True)
        elif re.search(r"Kernel panic|BUG:|Oops|WARNING:|general protection|soft lockup", line):
            self.failed = True
            print("WRONG the kernel says: " + line, flush=True)


def wires():
    """A bridge for each pair. It learns no addresses, as some checks send with made up ones."""
    for name, (queues, _) in PAIRS.items():
        run(f"ip link add {name}br type bridge mcast_snooping 0 stp_state 0 ageing_time 0")
        for end in (0, 1):
            run(f"ip tuntap add dev {name}{end} mode tap vnet_hdr" + (" multi_queue" if queues > 1 else ""))
            run(f"ip link set {name}{end} master {name}br")
            run(f"ip link set {name}{end} mtu 9000 up")
        run(f"ip link set {name}br up")
    # iptables of the machine has no part in this, and would put fragments together.
    for path in glob.glob("/proc/sys/net/bridge/bridge-nf-call-*"):
        with open(path, "w") as file:
            file.write("0")


def main():
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ask.add_argument("--kernel", default=KERNELS[-1])
    ask.add_argument("--all", action="store_true")
    ask.add_argument("--keep-log", metavar="FILE")
    ask.add_argument("words", nargs="*")
    words = ask.parse_args()
    missing = {package for tool, package in TOOLS.items() if not shutil.which(tool)}
    if missing:
        sys.exit(f"vm: apt-get install --no-install-recommends {' '.join(sorted(missing))}")
    cache = os.environ.get("XDP_VM_CACHE") or os.path.expanduser("~/.cache/rattle-network-vm")
    places = [kernel(it, cache) for it in (KERNELS if words.kernel == "all" else words.kernel.split(","))]
    if "XDP_VM" not in os.environ:  # From here on without a network.
        os.environ["XDP_VM"] = "1"
        os.execvp("unshare", ["unshare", "--net", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    wires()
    is_good = True
    with tempfile.TemporaryDirectory() as work:
        os.makedirs(f"{work}/made")
        compile_all(f"{work}/made")
        base_files(f"{work}/base.cpio", f"{work}/made")
        for place in places:
            start = time.monotonic()
            print(f"---- {open(f'{place}/version').read().split()[0]}, {subprocess.run(['qemu-system-x86_64', '--version'], stdout=subprocess.PIPE, text=True).stdout.splitlines()[0]}", flush=True)
            with open(words.keep_log or f"{work}/log", "a") as log:
                guest = Guest(place, f"{work}/base.cpio", words.all, words.words, log)
                try:
                    is_good = guest.watch() and is_good
                finally:
                    if guest.process.poll() is None:
                        guest.process.kill()
            if not guest.is_over:
                print("WRONG the guest ended early")
            print(f"     it took {time.monotonic() - start:.0f} s", flush=True)
    return 0 if is_good else 1


if __name__ == "__main__":
    sys.exit(main())
