"""Read packet captures (classic pcap and pcapng) and write classic pcap. Standard library only."""
import struct

LINKTYPE_ETHERNET = 1
PCAP_MAGICS = {0xA1B2C3D4: 1e-6, 0xA1B23C4D: 1e-9}  # microsecond and nanosecond timestamps
PCAPNG_SHB = 0x0A0D0D0A


class CaptureError(ValueError):
    pass


def read(path):
    """Yield (timestamp, frame bytes, original length, linktype) for every packet in a pcap or pcapng file."""
    with open(path, 'rb') as f:
        head = f.read(4)
        if len(head) < 4:
            raise CaptureError('file too short to be a capture')
        f.seek(0)
        if struct.unpack('<I', head)[0] == PCAPNG_SHB:
            yield from _read_pcapng(f)
        else:
            yield from _read_pcap(f)


def _read_pcap(f):
    hdr = f.read(24)
    if len(hdr) < 24:
        raise CaptureError('truncated pcap header')
    for endian in '<>':
        magic = struct.unpack(endian + 'I', hdr[:4])[0]
        if magic in PCAP_MAGICS:
            break
    else:
        raise CaptureError('not a pcap or pcapng file')
    scale = PCAP_MAGICS[magic]
    linktype = struct.unpack(endian + 'I', hdr[20:24])[0] & 0x0FFFFFFF
    rec = struct.Struct(endian + 'IIII')
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return  # end of file (a cut-off last record is common in live captures: stop, don't fail)
        sec, frac, incl, orig = rec.unpack(rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield sec + frac * scale, data, orig, linktype


def _read_pcapng(f):
    endian, ifaces = '<', []  # per interface: (linktype, seconds per timestamp unit)
    while True:
        bh = f.read(8)
        if len(bh) < 8:
            return
        btype, blen = struct.unpack(endian + 'II', bh)
        if btype == PCAPNG_SHB:  # section header: byte order can change per section
            bom = f.read(4)
            if len(bom) < 4:
                return
            endian = '<' if struct.unpack('<I', bom)[0] == 0x1A2B3C4D else '>'
            blen = struct.unpack(endian + 'I', bh[4:])[0]
            if blen < 12:
                raise CaptureError('corrupt pcapng block length')
            body = bom + f.read(blen - 12)
            ifaces = []
        else:
            if blen < 12:
                raise CaptureError('corrupt pcapng block length')
            body = f.read(blen - 8)
        if len(body) < blen - 8:
            return  # truncated last block
        if btype == 1 and len(body) >= 12:  # interface description
            linktype = struct.unpack(endian + 'H', body[:2])[0]
            ifaces.append((linktype, _tsresol(body[8:-4], endian)))
        elif btype == 6 and len(body) >= 24:  # enhanced packet
            iface, th, tl, incl, orig = struct.unpack(endian + 'IIIII', body[:20])
            if iface >= len(ifaces):
                continue
            linktype, unit = ifaces[iface]
            yield ((th << 32) | tl) * unit, body[20:20 + incl], orig, linktype
        elif btype == 3 and ifaces and len(body) >= 8:  # simple packet: interface 0, no timestamp
            orig = struct.unpack(endian + 'I', body[:4])[0]
            yield 0.0, body[4:4 + min(orig, len(body) - 8)], orig, ifaces[0][0]


def _tsresol(opts, endian):
    """Timestamp unit from the if_tsresol option (default: microseconds)."""
    i = 0
    while i + 4 <= len(opts):
        code, length = struct.unpack(endian + 'HH', opts[i:i + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = opts[i + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        i += 4 + (length + 3) // 4 * 4
    return 1e-6


class Writer:
    """Classic pcap writer (microsecond timestamps, Ethernet). snaplen limits stored bytes, orig_len keeps the real size."""

    def __init__(self, path, snaplen=65535):
        self.f = open(path, 'wb')
        self.snaplen = snaplen
        self.f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, snaplen, LINKTYPE_ETHERNET))

    def write(self, ts, frame, orig_len=None):
        data = frame[:self.snaplen]
        usec = round(ts * 1e6)
        self.f.write(struct.pack('<IIII', usec // 1_000_000, usec % 1_000_000, len(data), orig_len or len(frame)))
        self.f.write(data)

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
