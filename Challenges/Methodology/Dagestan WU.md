# Dagestan: Write-up

**Challenge:** Dagestan (Rev, Hard) | **Event:** L3m0n CTF, Snack Square | **File:** `dagestan.jpeg`

**Flag:** `L3m0n{41b89874dfd0e7d00b3ec0b0d3aafdbc}`

## 1. Challenge

The description is just "2-3 years dagestan and forget", and the only file is a JPEG meme (727x565). Since the category is Rev, the image is probably more than an image.

## 2. Triage

```
$ file dagestan.jpeg
JPEG image data, comment: "L3m0n{00000000000000000000000000000000}", ...
```

The comment holds a flag-shaped decoy of all zeros. Further checks:

- The file has an unusual structure: a second JPEG-style header (`FFE0 ... JFXX`) follows the first `FFD9` end marker.
- A ZIP signature (`PK\x03\x04`) sits at offset 209954, right after it.
- Python's `zipfile` opens the whole JPEG directly, because ZIP readers locate the central directory from the end of the file.

```python
import zipfile
zipfile.ZipFile('dagestan.jpeg').extractall('z')   # -> __main__.py (112 KB)
```

A ZIP containing `__main__.py` is a Python zipapp, so `python3 dagestan.jpeg` runs the file as a program. The JPEG is a polyglot.

## 3. Layer 1: the loader

The top of `__main__.py` is a small loader and one large `PAYLOAD` byte string:

```python
PREFIX_LEN = 65536

def keystream(prefix, n):
    k = hashlib.sha256(prefix).digest()
    out = b""; j = 0
    while len(out) < n:
        out += hashlib.sha256(k + j.to_bytes(4, "big")).digest(); j += 1
    return out[:n]

def main():
    path = sys.argv[0]
    with open(path, "rb") as f:
        prefix = f.read(PREFIX_LEN)
    ks = keystream(prefix, len(PAYLOAD))
    src = bytes(a ^ b for a, b in zip(PAYLOAD, ks)).decode()
    exec(compile(src, "<payload>", "exec"), g)
```

The key is derived from the first 64 KiB of the file being run (`sys.argv[0]`), which is the JPEG. Copying `__main__.py` out of the ZIP breaks the decryption, so the program only works from inside the picture. Offline, I decrypted the payload myself from the JPEG's first 65536 bytes and read it as text without executing it. This gives a 654-line Python program.

## 4. Layer 2: a word-based VM

The decrypted payload contains:

- `VOCAB`: 33 words (`years`, `two`, `parking`, `hoodie`, ... `forgot`).
- `SCRIPTURE`: about 5,100 words, which is the bytecode.
- A stack VM interpreter, `run(toks, flag)`.

### 4.1 Token decoding

`remember(path)` turns the words into numbers: `idx[word] ^ (keystream_byte & 31)`, again keyed by the JPEG's first 64 KiB. The last vocabulary word, `forgot`, is a RESET marker that is left unchanged.

An opcode number is then recovered per token as:

```
opnum = (token - rot(unit_pc, state, c1, c2)) % 32
state = (state * mul + opnum + add) % 32
```

The same opcode therefore looks different at each position, and the opcode-to-name table is also shuffled per code unit. A static linear disassembler needs to follow this running state.

### 4.2 Opcodes

The VM has 128-bit stack arithmetic: `DIG` (pushes a number 5 bits at a time), `ZERO`, `DUP`, `SWAP`, `OVER`, `ROT`, `PICK`, `ADD`, `SUB`, `MUL`, `XOR`, `AND`, `OR`, `SHL`, `SHR`, `ROTL`, `EQ`, `NOT`, jumps (`JMPF`, `JNZF`, `JNZB`), `LOADQ`, `LEN`, `MSET`, `MGET`, `ACCEPT`, `REJECT`, and `DECRYPT`.

`LOADQ i` pushes `flag[16*i : 16*i+16]` as a 128-bit big-endian integer, zero-padded on the right.

### 4.3 The key opcode: `DECRYPT`

```python
elif name == "DECRYPT":
    tag = pop(); unit_len = pop()
    k_src = flag[:16 * (block_idx + 1)]
    K = sha256(k_src).digest()
    if int.from_bytes(sha256(K).digest()[:4], "big") != tag:
        raise Forgot("drift collapsed")
    ks = keystream(K, unit_len)
    # decrypt the next unit_len tokens in place
    opnames, c1, c2, mul, add = derive_unit_env(K)   # new opcode table
    state = 0; unit_pc = 0; block_idx += 1
```

So the program is layered:

1. Unit 0 validates flag bytes 0-15.
2. On success, it decrypts unit 1 with a key derived from those 16 bytes. This also reshuffles the opcode table and constants.
3. Unit 1 validates bytes 16-31, and so on.

A wrong guess for a block gives a 4-byte tag mismatch, and the later code stays encrypted. This stops anyone from reading ahead or brute-forcing the whole flag at once.

## 5. Layer 3: the per-block check

I disassembled unit 0 using the default environment, merging each run of `DIG` pushes into one constant. The result is clear:

```
push C0; push 0; LOADQ; XOR           # x = C0 ^ flag_block
repeat ~12 times:
    x ^= x << a        # (some rounds)
    x ^= x >> b
    x = x * Cm  mod 2^128
    x = rotl128(x, r)
    x = x + Ca  mod 2^128
x ^= x << s
push TARGET; EQ; JNZF ...   # else REJECT
```

This is a hash-like mixing function, but every step is a bijection on 128 bits:

| Step | Inverse |
| --- | --- |
| `x ^= C` | same XOR |
| `x ^= x << s` / `x ^= x >> s` | iterate `x = y ^ (x << s)` until it converges (128/s + 2 times) |
| `x *= Cm` (Cm odd) | multiply by `pow(Cm, -1, 2**128)` |
| `rotl(x, r)` | `rotr(x, r)` |
| `x += Ca` | `x -= Ca` |

Because the check is invertible, the expected flag block can be computed directly from `TARGET` with no search.

## 6. Solving automatically

Units after the first can only be read once the previous block is known, so I wrote a tracing interpreter that mirrors the VM exactly and logs every executed operation:

1. Run the VM with the flag known so far. It rejects at the next unknown block's `EQ`.
2. From the log, pull out the unit's arithmetic ops (the LOADQ index, each xorshift, MUL, ROTL, ADD, and the `EQ` target).
3. Invert the chain from `TARGET` back to the block value.
4. Write that block into the flag, then re-run. The next unit decrypts, and repeat.

Results:

| Block | Recovered bytes |
| --- | --- |
| 0 | `L3m0n{41b89874df` |
| 1 | `d0e7d00b3ec0b0d3` |
| 2 | `aafdbc}` + 9 NUL pad bytes |

The third block has trailing zeros because `LOADQ` pads short input with `\x00`, so the real flag is 16 + 16 + 7 = 39 bytes. The solver loops once more when the padded flag is used, because the program checks `LEN`; stripping the padding fixes it.

## 7. Verification

Run through my tracer, the stripped candidate ends in `ACCEPT`. I also ran the real embedded script on the JPEG itself:

```
$ echo -n 'L3m0n{41b89874dfd0e7d00b3ec0b0d3aafdbc}' | python3 dagestan.jpeg
[2-3 years] what do you remember? Correct. Dagestan remembers.

$ echo -n 'L3m0n{000}' | python3 dagestan.jpeg
[2-3 years] what do you remember? Wrong. Wait 2-3 years and forget.
```

## 8. Flag

```
L3m0n{41b89874dfd0e7d00b3ec0b0d3aafdbc}
```

## 9. Takeaways

- **Polyglot files.** A JPEG with a ZIP appended is a valid zipapp. Always check for data after `FFD9` and signatures like `PK`.
- **Decoy flags.** The JPEG comment holds a decoy.
- **The image is the key.** The loader and the bytecode are both encrypted with a hash of the file's own bytes, so the payload only works inside the picture. Extract the key material from the original file rather than from extracted parts.
- **Obfuscation layers.** The word-vocabulary bytecode, drifting opcode mapping, per-unit shuffled opcode tables, and the hash-gated `DECRYPT` all slow down reading. None of it makes the actual check hard.
- **Check for invertibility.** Add, xor, xorshift, odd multiplication, and rotation are reversible on a fixed-width integer, so a "hash" built from only those can be inverted directly.
- **Trace, don't disassemble.** A tracing interpreter that logs executed ops handles shuffled opcodes, state drift, and self-modifying code without reimplementing the control flow by hand.
