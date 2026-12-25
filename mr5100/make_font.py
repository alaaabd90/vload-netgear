import gzip, struct, glob
from pathlib import Path

# pick a clean Latin 8x16 font
cands = ['/usr/share/consolefonts/Lat15-Terminus16.psf.gz',
         '/usr/share/consolefonts/Lat15-VGA16.psf.gz',
         '/usr/share/consolefonts/default8x16.psf.gz']
cands += glob.glob('/usr/share/consolefonts/*Terminus16.psf.gz')
cands += glob.glob('/usr/share/consolefonts/*VGA16.psf.gz')
font = None
for c in cands:
    if Path(c).exists():
        font = c; break
print('using', font)
d = gzip.open(font, 'rb').read()
# PSF2 magic
if d[:4] == b'\x72\xb5\x4a\x86':
    ver, hdrsize, flags, length, charsize, height, width = struct.unpack('<IIIIIII', d[4:32])
    print('PSF2 hdrsize', hdrsize, 'length', length, 'charsize', charsize, 'height', height, 'width', width)
    glyphs = d[hdrsize:hdrsize + length * charsize]
    # PSF2 glyphs are in unicode order; first 128 usually ASCII for these fonts.
    rows = height
    out = []
    for ch in range(128):
        g = glyphs[ch * charsize:(ch + 1) * charsize]
        # take first `rows` bytes (8 wide -> 1 byte per row)
        b = [g[r] if r < len(g) else 0 for r in range(16)]
        out.append(b)
elif d[:2] == b'\x36\x04':
    mode = d[2]; charsize = d[3]
    print('PSF1 mode', mode, 'charsize', charsize)
    glyphs = d[4:]
    out = []
    for ch in range(128):
        g = glyphs[ch * charsize:(ch + 1) * charsize]
        b = [g[r] if r < len(g) else 0 for r in range(16)]
        out.append(b)
else:
    raise SystemExit('unknown font format: ' + d[:4].hex())
lines = ['static const unsigned char font8x16[128][16] = {']
for ch in range(128):
    if 32 <= ch < 127:
        lines.append('[%d]={%s},' % (ch, ','.join('0x%02X' % x for x in out[ch])))
lines.append('};')
Path('font8x16.h').write_text('\n'.join(lines) + '\n')
print('wrote font8x16.h, glyphs', len(out))
# preview 'A'
print('A rows:', ['0x%02X' % x for x in out[65]])
