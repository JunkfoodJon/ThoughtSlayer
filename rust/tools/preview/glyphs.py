import struct, sys, glob, os

def cmap_codes(path):
    d = open(path, 'rb').read()
    num = struct.unpack('>H', d[4:6])[0]
    off = None
    for i in range(num):
        tag, _, o, _ = struct.unpack('>4sIII', d[12 + 16 * i: 28 + 16 * i])
        if tag == b'cmap': off = o
    n = struct.unpack('>H', d[off + 2: off + 4])[0]
    codes = set()
    for i in range(n):
        pid, eid, so = struct.unpack('>HHI', d[off + 4 + 8 * i: off + 12 + 8 * i])
        t = off + so
        fmt = struct.unpack('>H', d[t:t + 2])[0]
        if fmt == 4:
            segx2 = struct.unpack('>H', d[t + 6:t + 8])[0]
            ends = struct.unpack('>%dH' % (segx2 // 2), d[t + 14:t + 14 + segx2])
            starts = struct.unpack('>%dH' % (segx2 // 2), d[t + 16 + segx2:t + 16 + 2 * segx2])
            for s, e in zip(starts, ends):
                if s != 0xFFFF: codes.update(range(s, e + 1))
        elif fmt == 12:
            ng = struct.unpack('>I', d[t + 12:t + 16])[0]
            for g in range(ng):
                s, e, _ = struct.unpack('>III', d[t + 16 + 12 * g: t + 28 + 12 * g])
                codes.update(range(s, e + 1))
    return codes

want = [int(x, 16) for x in sys.argv[1:]]
base = glob.glob(os.path.expanduser('~/.cargo/registry/src/*/epaint-0.28.1/fonts/'))[0]
allc = set()
for f in ['Hack-Regular.ttf', 'Ubuntu-Light.ttf', 'NotoEmoji-Regular.ttf', 'emoji-icon-font.ttf']:
    c = cmap_codes(os.path.join(base, f))
    allc |= c
    print(f, [hex(w) for w in want if w in c])
print('MISSING', [hex(w) for w in want if w not in allc])
