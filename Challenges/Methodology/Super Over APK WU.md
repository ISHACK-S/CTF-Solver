# Super Over APK: Write-up

**Challenge:** Super Over APK (Rev, Hard) | **Event:** L3m0n CTF, Mighty Street | **File:** `msd.apk`

**Flag:** `L3m0n{be2620774c296df4d9e77647edbca07d}`

## 1. Challenge

A cricket score-validator Android app checks a submitted "score code" before declaring a Super Over win. The hint says the interesting part of the check is not where you'd expect it, which points to native code.

## 2. Recon

An APK is a zip, so I unpacked it:

```
unzip msd.apk -d apk
```

The app's own code is tiny and lives in `classes3.dex` (package `com.l3m0nctf.superover`). There is also a native library, `lib/{arm64-v8a,x86_64}/libscorecheck.so`, exporting two JNI functions:

- `Java_..._SuperOver_nativeVerify`
- `Java_..._SuperOver_nativeAntiFrida`

I disassembled the dex with androguard and the `.so` with `objdump -d -M intel`.

## 3. Java layer: mostly decoys

`SuperOverActivity$1.onClick` trims and lowercases the input, runs `fridaCheck()`, then `verifyScore()`. On success it displays `Super Over Win! Flag: L3m0n{<input>}`.

So the flag is the input that passes the check, wrapped in `L3m0n{}`.

`SuperOver.verifyScore(String)` does this:

1. If the input equals `CRICKET_WIN_2026` (case-insensitive), it logs *"Decoy code entered - wrong path"* and returns false.
2. Otherwise it returns `nativeVerify(input) == 1`.

Three traps:

| Trap | Where | Why it is a decoy |
| --- | --- | --- |
| `CRICKET_WIN_2026` | `verifyScore` | Explicitly rejected |
| `L3m0n{51deba110ffb0a7c1ea7edfacead0bed}` | `qaSelftestReference()` | Never called |
| Same flag in `[scorecheck] build 41-qa selftest=PASS ref=...` | `.rodata` of the `.so` | Just a string, never compared against |

`fridaCheck()` looks for `frida.agent.Agent`, a Koush superuser class, known frida-server paths, and calls `nativeAntiFrida`, which scans `/proc/self/maps` for `frida-agent`, `libriru` and `libfrida`. It only shows "Tampering detected!" and does not affect the answer, so static analysis avoids it entirely.

## 4. Native layer: `nativeVerify`

The function is 1280 bytes at `0x9b0` in the x86-64 build. Reading the assembly gives this logic.

### 4.1 Input parsing

- `strlen(input)` must equal `0x20` (32).
- Each pair of characters is parsed as a hex byte. Only `0-9` and `a-f` are accepted, so lowercase only. Result: 16 bytes `in[0..15]`.

### 4.2 Keystream

An xorshift32 generator is seeded with `0x4b1d7c3a`. It produces 112 bytes:

```python
x = 0x4b1d7c3a
for _ in range(112):
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    K.append((x >> 19) & 0xFF)
```

### 4.3 Six rounds

The 16-byte state `s` goes through 6 rounds. Round `r` uses `K[16r .. 16r+15]`.

1. **Key add:** `x[j] = (s[j] + k[j]) & 0xFF`
2. **Chain 1 (rol 3, xor):**
   - `y[0] = rol(x[15],3) ^ x[0]`
   - `y[j] = rol(y[j-1],3) ^ x[j]` for `j = 1..15`
3. **Chain 2 (rol 5, add):** starting with `prev = y[7]`, walk `y` in the order 6,5,4,3,2,1,0,15,14,...,8,7:
   - `t[i] = rol(prev,5) + y[idx]`, `prev = t[i]`
4. **Reorder:** the new state is `s[j] = t[15-j]`.

### 4.4 Final comparison

The last 16 keystream bytes `K[96..111]` are XORed with a 16-byte constant at `.rodata:0x660`:

```
7fb9f5f1 1a8efd69 546b66fb a5918c1d
```

The 16 state bytes after round 6 must equal `K[96+i] ^ C[i]` for all `i`. The compare is an SSE `pcmpeqb` followed by `pmovmskb == 0xffff`.

## 5. Solving

Every operation (byte add, rotate, xor) is invertible, so the check can be run backwards. The key point is that each round's chains can be undone from the end:

- **Undo chain 2:** `y[7] = t[15] - rol(t[14],5)`, then `y[6] = t[0] - rol(y[7],5)`, and in general `y[order[i]] = t[i] - rol(t[i-1],5)`.
- **Undo chain 1:** `x[j] = y[j] ^ rol(y[j-1],3)` for `j >= 1`, then `x[15] = y[15] ^ rol(y[14],3)`, then `x[0] = y[0] ^ rol(x[15],3)`.
- **Undo key add:** `s[j] = x[j] - k[j]`.

Start from `target[i] = K[96+i] ^ C[i]` and undo rounds 5 down to 0:

```python
rol = lambda v,n: ((v<<n)|(v>>(8-n))) & 0xFF

def inv_round(s, k):
    t = [s[15-i] for i in range(16)]
    order = [6,5,4,3,2,1,0,15,14,13,12,11,10,9,8,7]
    y = [0]*16
    y[7] = (t[15] - rol(t[14],5)) & 0xFF
    y[6] = (t[0]  - rol(y[7],5))  & 0xFF
    for i in range(1,15):
        y[order[i]] = (t[i] - rol(t[i-1],5)) & 0xFF
    x = [0]*16
    for j in range(1,16): x[j] = y[j] ^ rol(y[j-1],3)
    x[15] = y[15] ^ rol(y[14],3)
    x[0]  = y[0]  ^ rol(x[15],3)
    return [(x[j]-k[j]) & 0xFF for j in range(16)]

s = [K[96+i] ^ C[i] for i in range(16)]
for r in range(5, -1, -1):
    s = inv_round(s, K[16*r:16*r+16])
print(bytes(s).hex())
```

Output:

```
be2620774c296df4d9e77647edbca07d
```

Running the forward rounds on this value gives exactly the target, so the model is self-consistent.

## 6. Verification against the real binary

My forward model came from reading assembly, so I also validated it against the actual machine code. I emulated `nativeVerify` from the x86-64 `.so` with Unicorn:

- A fake `JNIEnv` vtable supplies `GetStringUTFChars` (offset `0x548`) and `ReleaseStringUTFChars` (offset `0x550`).
- A small stub replaces the `strlen` PLT entry.
- `FS_BASE` is mapped so the stack canary read works.

Results:

```
be2620774c296df4d9e77647edbca07d -> 1   (pass)
00000000000000000000000000000000 -> 0   (fail)
```

## 7. Flag

The app wraps the lowercased input as `L3m0n{...}`:

```
L3m0n{be2620774c296df4d9e77647edbca07d}
```

## 8. Takeaways

- The hint was literal: the real check is in the native library, not the Java code.
- Decoys include a hardcoded flag, a rejected "magic" string, and an unused QA reference repeated in the `.so`. Always check whether a candidate flag is actually compared against anything.
- Anti-Frida checks are irrelevant when the check is simple enough to invert statically.
- A tiny emulator harness with Unicorn is a cheap way to confirm a hand-derived model of native code.
