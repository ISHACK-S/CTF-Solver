# Metronome – Reverse Engineering Write-up

**Challenge:** Metronome (Rev, Medium, by mr.V\_007), CH 3 · Gadget Galaxy **Flag:** `L3M0N{it_ticks_because_it_watches_itself_3087}` (The binary prints `L3M0N`. The challenge page shows `L3m0n`, so if the platform rejects the first form, use the lowercase variant.)

## 1. Overview

The task gives a stripped x86-64 ELF. It asks for a 16-character licence key. With the right key it prints a calibration record containing the flag. The solution recovers the key by inverting a 4-round Feistel network, then decrypts the record with a stream cipher seeded from the key.

## 2. Initial triage

- `file`: ELF 64-bit, dynamically linked, stripped.
- `strings` shows ` licence key:  `, `licence length rejected`, `escapement fault` and `licence accepted`. It also imports `ptrace`, `strlen`, `strcspn` and `fgets`.
- No flag appears in plain text, so it is encrypted in `.rodata` and only decrypted on success.

## 3. Program flow (from `objdump -d`)

`main` (0x401591) does the following:

1. Calls `ptrace(PTRACE_TRACEME)`. If that fails (a debugger is attached) it prints *escapement fault* and exits.
2. Takes the key from argv\[1\] or prompts with `fgets`. It strips the newline with `strcspn` and requires `strlen == 16`.
3. Calls the key schedule at 0x40136e to produce four 64-bit round keys.
4. Calls the check at 0x4012cd. If it returns non-zero, the decryptor at 0x4014aa runs and prints the record.

## 4. Anti-tamper key schedule (0x40136e)

The key schedule is seeded by an FNV-1a hash of the program's own code bytes, from `0x401236` to `0x401320`. That range covers the rotate helper, the Feistel round function and the Feistel driver. Patching in a breakpoint (`0xCC`) or patching the logic changes the hash, which silently corrupts all round keys.

There is also an `rdtsc` timing check around the hash. If the hash takes more than `0x2faf080` cycles (a sign of single-stepping), the seed is XORed with `0xdeadbeefcafebabe`.

Because the code bytes are static, the hash can be computed offline from the file, and no debugger or timing is involved.

The round keys come from this loop, run four times. The loop counter `rcx` steps by `0x6a09e667f3bcc909` and stops when it reaches `0xa827999fcef32424`, which is exactly 4 steps modulo 2^64.

```
rax = 0x243f6a8885a308d3
for i in range(4):
    rax = rax * 0x9e3779b97f4a7c15
    rax ^= 0xa5a5a5a55a5a5a5a
    rax ^= rax >> 31
    t = (rcx + rax) ^ seed          # seed = FNV(code bytes)
    t *= 0xd6e8feb86659fd93
    t ^= t >> 32
    k[i] = t
    rcx += 0x6a09e667f3bcc909
```

## 5. The licence check (0x4012cd / 0x401280 / 0x401248)

The 16-byte key is split into two little-endian qwords, `(a, b)`. Four Feistel rounds run:

```
(a, b) -> (b, a XOR F(b, k_i))
```

The round function F (0x401248) is:

```
r = (x + k) * 0x9e3779b97f4a7c15
r ^= rol(r, 29)
r *= 0xbf58476d1ce4e5b9
F = rol(r, 32) ^ r
```

The final `(a, b)` is compared with two constants in `.rodata`:

- `0xf23f6e20f23a6744` at 0x4020a0
- `0x4dd1e5f839ad80e6` at 0x4020a8

## 6. Inverting the check

A Feistel round is invertible even though F is not. Given `(a', b') = (b, a ^ F(b, k))`:

```
b = a'
a = b' ^ F(a', k)
```

Starting from the two constants and applying the rounds in reverse order (k3, k2, k1, k0) gives the key:

```
QJGF5CBFPQ-BN4Q6
```

Running the forward direction on this key reproduces both constants, which confirms it.

## 7. Decrypting the record (0x4014aa)

On success, the 137-byte blob at 0x4020c0 is decrypted:

1. **Seed:** a hash of the key (0x401428). It starts at `h = 0x9e3779b97f4a7c15`. For each byte, `h = (c ^ h) * 0x100000001b3`, then `h ^= h >> 29`. A result of 0 becomes 1.
2. **Generator (0x401473):** an xorshift64 step with `x ^= x>>12; x ^= x<<25; x ^= x>>27`, whose output is `x * 0x2545f4914f6cdd1d`. A new value is drawn every 8 bytes.
3. **Decryption:** `out[i] = ((value >> (8*(i&7))) & 0xff) ^ blob[i]`.

The plaintext:

```
TIMING RACK CALIBRATION RECORD
chassis licence accepted, escapement nominal
vendor token: L3M0N{it_ticks_because_it_watches_itself_3087}
```

## 8. Verification

```
$ echo 'QJGF5CBFPQ-BN4Q6' | ./metronome
licence key: METRONOME: licence accepted
TIMING RACK CALIBRATION RECORD
...
vendor token: L3M0N{it_ticks_because_it_watches_itself_3087}
```

## 9. Solver

```python
import struct
d = open('metronome','rb').read()
M = (1<<64)-1
rd = lambda v,n: d[v-0x400000:v-0x400000+n]
rol = lambda x,n: ((x<<n)|(x>>(64-n))) & M

c1, c2 = struct.unpack('<QQ', rd(0x4020a0, 16))
ln = struct.unpack('<Q', rd(0x4020b0, 8))[0]
blob = rd(0x4020c0, ln)

# seed = FNV-1a over code bytes 0x401236..0x401320
seed = 0xcbf29ce484222325
for b in rd(0x401236, 0x401320-0x401236):
    seed = ((seed ^ b) * 0x100000001b3) & M

# round keys
rax, rcx, ks = 0x243f6a8885a308d3, 0, []
for _ in range(4):
    rax = (rax * 0x9e3779b97f4a7c15) & M
    rax ^= 0xa5a5a5a55a5a5a5a
    rax ^= rax >> 31
    t = ((rcx + rax) & M) ^ seed
    t = (t * 0xd6e8feb86659fd93) & M
    t ^= t >> 32
    ks.append(t)
    rcx = (rcx + 0x6a09e667f3bcc909) & M

def F(x, k):
    r = ((x + k) * 0x9e3779b97f4a7c15) & M
    r ^= rol(r, 29)
    r = (r * 0xbf58476d1ce4e5b9) & M
    return rol(r, 32) ^ r

# invert Feistel
a, b = c1, c2
for k in reversed(ks):
    a, b = b ^ F(a, k), a
key = struct.pack('<QQ', a, b)
print(key)

# decrypt record
s = 0x9e3779b97f4a7c15
for c in key:
    s = ((c ^ s) * 0x100000001b3) & M
    s ^= s >> 29
s = s or 1
out, r = bytearray(), 0
for i in range(ln):
    if i % 8 == 0:
        s ^= s >> 12
        s ^= (s << 25) & M
        s ^= s >> 27
        r = (s * 0x2545f4914f6cdd1d) & M
    out.append(((r >> (8*(i & 7))) & 0xff) ^ blob[i])
print(out.decode())
```

## 10. Takeaways

- The anti-debug and self-hash checks only matter if you run the binary under a debugger. Reading the disassembly and recomputing the self-hash statically avoids them.
- A Feistel structure is invertible regardless of how strong the round function is, so the licence check never protected the key.
- Name of the game: *the metronome ticks because it watches itself*, which refers to the self-hashing key schedule.
