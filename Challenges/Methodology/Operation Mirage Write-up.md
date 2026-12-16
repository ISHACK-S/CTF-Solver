# Operation Mirage – CTF Write-up

Nov 28, 2026 · @ISK3

Operation Mirage (Forensics, 438 pts, 57 solves) hides the flag `L3m0n{ch4m3l30n_v4ult_h34d3r_r3p41r_4nd_p0lygl0t_m4st3ry}` in a deliberately broken JPEG that also carries an encrypted zip.

## Challenge

The only artifact is `classified.bin`, which triage tools dismiss as memory debris. The story hints at a "warped lens" to realign and a vault "buried beyond the frame". The solve chains five fixes: header, quantization table, image height, QR finder squares, and an XOR-obfuscated zip.

## Step 1: Repair the header and quantization table

The file starts with `DE AD BE EF 00 10 4A 46 49 46`, which is a JFIF header with its first four bytes (`FF D8 FF E0`) overwritten. Restoring them makes it parse as a JPEG. The `DQT`, `SOF`, `DHT` and `SOS` markers are all present, and `FF D9` sits near the end.

The first quantization table (`FF DB 00 43 05 00 00 ...`) is wrong in two ways:

- The ID byte is `05` instead of `00`, so the luma table is never found.
- All 64 values are `00`, so every luma coefficient dequantizes to zero.

Setting the ID to `00` and filling the table with a small flat value fixes it. A value of 10 looks muddy and 3 is sharp. Values 1, 2 and 5 also work, since the QR still decodes, so the exact value is not important.

The `APP2` segment holds a hint: `CHAMELEON_CIPHER:` followed by 25 bytes. XORing those with `0x5A` (the key given later in the image) yields `sp3ctr4l_sh1ft_c4m0ufl4g3`. A brute force over single-byte keys also finds it, because it is the only readable result.

## Step 2: Restore the image height

The repaired image is 1280x360 and shows a banner saying the feed is cropped and needs a 16:9 reconstruction. The `SOF0` marker (`FF C0`) stores height `01 68` (360) then width `05 00` (1280). Changing the height to `02 D0` (720) makes the decoder read the scan data that was already in the file and reveals the bottom half.

That half contains the access protocol, which lists the remaining steps:

1. Rebuild the three 7x7 finder squares of the damaged QR code to read the codename.
2. The vault key is `<SCANNED_CODENAME>#<AUX_TOKEN>`.
3. The auxiliary token is in the `APP2` marker, decrypted with `byte ^ 0x5A`.
4. The exfiltration vault is appended after `FF D9`, de-obfuscated with a repeating XOR using the scanned codename.

## Step 3: Rebuild the QR code

The QR sits at about x=88..238, y=428..578 in the 1280x720 render. Its width is 150 px and each module is 6 px, so it is a 25x25 version 2 code. I sampled each module's centre, then redrew the top-left, top-right and bottom-left finder squares as the protocol describes: a 7x7 black outer ring, a 5x5 white ring, and a 3x3 black core.

With the quantization value at 3 the data modules are clean. At 10 they are noisy and the code does not decode. After a quiet zone was added, OpenCV's `QRCodeDetector` returned:

```
CODENAME: MIRAGE-PHANTOM-9472
```

The file's tail contains decoys such as `-PHANTOM-V472` and `MANTOM-9472MIR`. The scanned codename is the real key.

## Step 4: Unpack the vault and read the flag

The only `FF D9` in the file is at offset 264215, so the appended data starts at offset 264217 and is 1,552 bytes long. XORing it with the repeating key `MIRAGE-PHANTOM-9472` gives a file that starts with `PK 03 04`, a zip. This is the polyglot: the same file is a JPEG for image viewers and carries a zip that `binwalk` and `strings` cannot see through the XOR.

The zip holds `flag.txt` and `operation_mirage_manifest.log`, and is password protected. The password is the vault master key from the protocol, `<SCANNED_CODENAME>#<AUX_TOKEN>`:

```
MIRAGE-PHANTOM-9472#sp3ctr4l_sh1ft_c4m0ufl4g3
```

Extracting `flag.txt` with that password gives:

```
L3m0n{ch4m3l30n_v4ult_h34d3r_r3p41r_4nd_p0lygl0t_m4st3ry}
```

## Solve script

This reproduces the whole chain. It needs Pillow, NumPy and OpenCV. Run it from a different directory than the input file.

```python
import io, zipfile
import numpy as np, cv2
from PIL import Image

d = bytearray(open('classified.bin', 'rb').read())

# 1. fix magic, quant table id and values, image height
d[:4] = b'\xff\xd8\xff\xe0'
q = d.find(b'\xff\xdb')
d[q+4] = 0
for i in range(64):
    d[q+5+i] = 3
s = d.find(b'\xff\xc0')
d[s+5:s+7] = (720).to_bytes(2, 'big')

# 2. APP2 token
a = d.find(b'CHAMELEON_CIPHER:') + 17
token = bytes(b ^ 0x5a for b in d[a:a+25]).decode()

# 3. sample the 25x25 QR, redraw finders, decode
im = np.array(Image.open(io.BytesIO(bytes(d))).convert('L'))
ox, oy, m, N = 88, 428, 6, 25
g = np.array([[int(np.median(im[oy+r*m+1:oy+r*m+5, ox+c*m+1:ox+c*m+5]) < 128)
               for c in range(N)] for r in range(N)])
for r0, c0 in ((0, 0), (0, 18), (18, 0)):
    for i in range(7):
        for j in range(7):
            g[r0+i, c0+j] = int(i in (0, 6) or j in (0, 6) or (2 <= i <= 4 and 2 <= j <= 4))
img = np.pad(np.kron(1-g, np.ones((12, 12)))*255, 60, constant_values=255).astype('uint8')
codename = cv2.QRCodeDetector().detectAndDecode(img)[0].split(': ')[1]

# 4. XOR the data after FFD9, open the zip
t = d[d.find(b'\xff\xd9') + 2:]
z = bytes(b ^ codename.encode()[i % len(codename)] for i, b in enumerate(t))
zf = zipfile.ZipFile(io.BytesIO(z))
print(zf.read('flag.txt', pwd=f'{codename}#{token}'.encode()).decode())
```

## Takeaways

- A file that fails `file` and `binwalk` may only have a few corrupted header bytes. Check the magic bytes, then the marker structure.
- JPEG headers can hide content: a wrong frame height crops the image, and a bad quantization table blanks or blurs it.
- Challenge images often print their own instructions, so read the whole picture once it renders.
- Scanner-evading polyglots can be defeated by XORing data after the end-of-image marker, once the key is known.
