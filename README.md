# PokeAlliance: Assets & Cryptography Documentation

PokeAlliance is a PokeTibia (OTClient fork, DirectX build). Its client is `PokeAlliance_dx.exe` (x86-64, base `0x140000000`). PokeAlliance uses standard crypto (**AES-256-GCM + zlib** via an embedded OpenSSL 3.x EVP), and one global 32-byte key covers both the asset tree and the `PKB1` sprite container.

In the last analysis i did, modules/ shipped .otmod manifests and .lua scripts as ordinary PKA1 files. They're gone now but they did not move into the client. The Nov 6 build is a native C++ port: the module logic was rewritten in C++, no Lua interpreter is linked statically or dynamically, and there is no luaL_loadbuffer to hand anything to. Dumping the 98.8 MB unpacked image and taking nine whole-process snapshots across a real login returns zero Lua literals, zero bytecode headers, no lua/luajit DLL, and no .lua, .luac or .otmod file ever opened. The CDN manifest has no .lua or .otmod, so modules/ only holds UI assets (.otui/.png/.svg/.mp4/.json).

## 1. The Assets

The installed client ships **7,760 asset files** (~767.2 MB) under `data/` and `modules/`, all AES-256-GCM + zlib except `things.spr`, which is the `PKB1` container (§2), and one plain `.json`. (The 2026-12-22 pack also adds the plaintext `assets.pkm` at the client root: a `PKM1` manifest with 7,763 entries = 7,760 assets + 3 root DLLs.)

| Extension | Files | Size | What it is |
|---|---:|---:|---|
| `.png` | 7,173 | 189.6 MB | UI, UX, icons, itens/pokemons images, bitmap font atlases |
| `.otui` | 251 | 328.4 KB | OTML widget trees: every window and widget in the UI |
| `.ogg` | 133 | 97.8 MB | sound effects and music |
| `.frag` | 106 | 42.7 KB | GLSL fragment-shader sources |
| `.svg` | 41 | 11.2 KB | vector profile/wallet/navigation icons |
| `.otfont` | 30 | 4.3 KB | font descriptors, both kinds (bitmap and TTF; see below) |
| `.ttf` | 16 | 3.9 MB | TrueType files loaded via `.otfont` |
| `.mp4` | 2 | 8.0 MB | profile background and video-player clip |
| `.otml` | 2 | 56.7 KB | OTClient Markup Language config trees (see below) |
| `.spr` | 1 | 465.5 MB | the sprite atlas: every tile graphic in the game (§3) |
| `.dat` | 1 | 1.9 MB | object definitions: what every item/creature *is* (§4) |
| `.otfi` | 1 | 157 B | the loader's format manifest (see below) |
| `.pka` | 1 | 231 B | `things/collisions.pka`, PKA1-encrypted collision data |
| `.json` | 1 | 573 B | `game_compendium/images/maps/ice.json`, plain map metadata |
| `.rc` | 1 | 83 B | Windows resource script (see below) |
| **Total** | **7,760** | **767.2 MB** | |

- **`things.spr` is one file now.** The old `.part1 … part3` split is gone; the single `PKB1` container is described in §2.
- **`.ttf` fonts are now `PKA1`-encrypted**; older builds shipped them raw.

### The unusual formats

- **`.otfi`**: manifest for the dat/spr pair. `extended: true` (u32 sprite IDs), `custom: false`, `transparency: true` (RGBA), no frame durations/groups: the 10.98 feature set (§3–§5). Frame timing comes from attribute `0x2C` instead (§4).
- **`.otml`**: indentation-based config, same parser family as `.otui`. `cursors.otml` maps 7 cursors to images and click points; `things.otml` (197.3 KB plain) is a per-thing override table (opacity, speed, sound, split-sprite, …) for ~20.7k ids.
- **`.otmod`**: module manifest: name, Lua scripts, sandbox and load order. Older builds only; none ship now (see the note at the top).
- **`.otfont`**: font descriptor, either a bitmap `.png` atlas or a TTF family with per-style `.ttf` files. That's why both extensions ship.
- **`.rc`**: stale Windows icon script (`IDI_ICON1 ICON "otcicon.ico"`). No `.ico` ships and the loader ignores it; encrypted only because it sits in `data/images/ui/`.

## 2. The Encryption

```
AES-256-GCM → zlib (RFC 1950)
```

**Key (32 bytes)**: no per-file derivation; one global key (current 2026-12-22 build: `69dd0df6b37795ec083c15f1833c4ca7dffdb515108c98870a5b78f7e4f4bfae`).

### File format

Every asset except `things.spr` starts with a `PKA1` header:

```
+0x00   4       "PKA1" magic
+0x04   4       flags
+0x08   12      GCM nonce
+0x14   16      salt        (flags & 1 only)
+0x24   32      masked key  (flags & 1 only)
        ...     ciphertext
        last 16 GCM tag
```

The header is **68 bytes when `flags & 1`**, 20 bytes otherwise. **The AAD is the entire header**; that single detail is what makes or breaks the tag check. GCM is a stream cipher, so the payload is not block-aligned. Inflate the plaintext to get the original file.

### `init.lua` (absent in this build)

The 68-byte path (`flags & 1`) is unused here: no installed asset sets it. Older builds used it so `init.lua` could hide the same key via `master XOR SHA256(master || salt)`.

The Themida-packed image shows no plaintext strings, no Lua bytecode and no zlib streams; `.rsrc` is just a 22 KB icon/manifest. All 7,760 asset files are on disk (1,213 under `/modules/`), so the scripts come from the binary or the login server and stay in memory.

### `PKB1`: `things.spr`

`things.spr` is one 465,484,628-byte container of 5,038 individually encrypted 262,144-byte blocks, using the **same** `HARD` key:

```
+0x00   4       "PKB1" magic
+0x04   4       version = 1
+0x08   4       blockSize = 0x40000 (262,144)
+0x0C   4       total uncompressed size = 1,320,457,529
+0x14   4       chunk count = 5,038
+0x18   16      blob (not used for decryption)
+0x28   4       dataStart = 0xEC6C (60,524)
+0x30   ...     index: 5,037 x (u32 size, u32 end offset, u32 flags = 0)
                + u32 last chunk size = 11,689
+0xEC50 12      header GCM nonce
+0xEC5C 16      header GCM tag (AAD = header[0:0xEC50], plaintext = empty)
+0xEC6C ...     chunk data
```

Each chunk is `nonce(12) || AES-256-GCM(zlib(block), HARD) || trailing 16 B`. Skipping `verify()` recovers the zlib stream, and `zlib.decompress()` ignores the trailing 16 bytes. Equivalently, use `AES-256-CTR` with `IV = nonce || 0x00000002` (GCM's first encryption counter). All 5,038 chunks inflate: 5,037 × 262,144 B + a final 38,201 B = exactly 1,320,457,529 bytes.

`AES-256-GCM(HARD, nonce = trailer[0:12], AAD = header[0:0xEC50], plaintext = "")` verifies against `trailer[12:28]` (the header tag is over an empty plaintext).

### Decryptor reference

```python
import zlib
from Crypto.Cipher import AES

HARD = bytes.fromhex(
    "69dd0df6b37795ec083c15f1833c4ca7dffdb515108c98870a5b78f7e4f4bfae")

data  = open(path, "rb").read()
flags = int.from_bytes(data[4:8], "little")
hdr   = 68 if flags & 1 else 20 

c = AES.new(HARD, AES.MODE_GCM, nonce=data[8:20])
c.update(data[:hdr])
plain = zlib.decompress(c.decrypt_and_verify(data[hdr:-16], data[-16:]))
```

Per `PKB1` chunk, after slicing it out with the `+0x30` index:

```python
chunk = open(chunk_path, "rb").read()
nonce = chunk[:12]                         
c = AES.new(HARD, AES.MODE_GCM, nonce=nonce)
block = zlib.decompress(c.decrypt(chunk[12:-16]))
```

A complete decryptor for the asset tree is included in `decryptall.py`.

```
python decryptall.py [game_dir] [out_dir]
```

## 3. `things.spr`: Sprite Archive

No per-sprite encryption inside: once the `PKB1` container is decrypted, sprite data is raw RLE:

```
+0x00   u32             signature 0x5D97AB7B
+0x04   u32             sprite count = 1,084,742
+0x08   u32[count]      absolute offsets; entry i-1 = sprite ID i (1-based)
                        entry 0 (sprite ID 1) = 0 (null slot, part of the table)
                        table ends at 4,338,976 = 8 + 4 × 1,084,742
        sprite data:    3-byte colorkey (FF 00 FF) + u16 data_size
                        + RLE chunks { u16 transparent, u16 colored,
                                       colored × 4 bytes RGBA }
```

Verified on all 681,433 non-null sprites: offsets monotonic, last sprite ends exactly at EOF (403,309 offsets are zero). Two quirks:

- **The offset table starts at `+0x08`, not `+0x0C`.** What looks like a "reserved" u32 is sprite ID 1's null entry. Reading from `+0x0C` shifts every sprite by one table entry → chopped tiles and neighbor sprites leaking in. This single off-by-one was the root cause of a long "torn sprites" debugging saga.
- **Trailing transparent run is omitted**: sprites can decode to fewer than 1024 pixels; the client fills the rest with transparency. ObjectBuilder needs exactly 1024, so converters must append a trailing `(transparent, 0)` chunk.

## 4. `things.dat`: Object Definitions

```
+0x00   u32   signature 0xBCBCF8F6
+0x04   u16   items = 53,091    (IDs from 100)
+0x06   u16   creatures = 4,295 (IDs from 1)
+0x08   u16   effects = 3,867
+0x0A   u16   missiles = 511    (412 here + 99 at the end of effects)
+0x0C   records: { attribute bytes … 0xFF } { visual block }
        visual: u8 width, u8 height, [u8 exactSize if w>1 or h>1],
                u8 layers, patternX, patternY, patternZ, frames,
                u32 spriteID × (w×h×layers×pX×pY×pZ×frames)
```

- **Sprite-ID list order is stock**: `[frames][pz][py][px][layers][h][w]`: the client reads the list sequentially with no permutation. Any "remap" scrambles correct data (the second root cause of the torn-sprites saga).
- **Custom attribute table** (do NOT trust stock Tibia tables): `0x08`, `0x28`, `0x29` are **flags** here (not payloads); `0x2A` has a fixed **16-byte** payload (8×i16); `0x2B` **5 B**; `0x2C` is **variable**: `u8 count + count × u32 ms` of frame durations (101×; mostly 100 ms, also 75 ms, one 800 ms and two 60,000 ms); `0x2D` **4 B** (2,242×); `0x2E` **11 B** (29×, items 52548–52573 and 52636–52638); `0x2F` **1 B** (1,589×); `0x30` **4 B** (150×, creatures). With those, the whole 10,582,082-byte file parses to exact EOF. Re-pin this table after every client update; `0x2C` is exactly what broke the September converter.
- **No stock animator blocks** in the visual data: the client synthesizes 100 ms phases for multi-frame records; the 101 `0x2C` above are the only stored timing, and `pka2ob.py` turns it back into a normal 100 ms animator.
- **Category tails are stored one block early**: the last 99 item records are outfits, the last 98 creature records are effects and the last 99 effect records are missiles. The header counts are correct in aggregate, but a parser reading each count in turn sees only 412 missiles and labels those 99 records as effects. The first ObjectBuilder conversion showed them as effects 3769–3867; they are missiles.

## 5. ObjectBuilder Conversion

Conversion to Tibia 10.56 extended for ObjectBuilder 0.6.0 is implemented in `pka2ob.py` (reads `decrypted/data/things/`, writes `objectbuilder/`):

- Signatures → `0x542143B0` (dat) / `0x542143DE` (spr), already in OB 0.6.0's `config/versions.xml` as `10.56`, with `32x32` / `dataSize=4096` in `config/sprites.xml`. No OB config edits needed.
- All attributes stripped (`0xFF` only); visual data kept. Outfits get the 10.56 frame-group marker; multi-frame records get a synthesized animator (100 ms phases).
- **No sid remap, no direction flip** (§4).
- Sprites copied verbatim + the trailing transparent pad from §3; on the current build 323,778 of the 681,433 non-null sprites need it.
- **4096 clamp**: records exceeding OB's per-thing sprite limit are clamped by dropping trailing frames (47 records on the current build).
- **Category reshuffle** (re-derived on the 2026-12-22 build; the old 07-22 OB counts 50,605 / 3,888 / 2,980 / 152 are stale): the three tails from §4 are prepended to outfits, effects and missiles, preserving on-disk order. Resulting OB counts: items 52,992 records (header 53,091), outfits 4,296, effects 3,866, missiles 511.
- Outfit views *can* be horizontally centered post-conversion by appending shifted copies as new sprites (deduped by content hash) and rewriting outfit sid refs; originals untouched. This is an **optional, unapplied** step; the 592,330 → 710,760 sprite figures are from the 2026-07-22 build and do not describe the delivered 1,084,742-sprite folder.

ObjectBuilder needs all three files in **one folder**. `pka2ob.py` writes `objectbuilder/` with `Tibia.dat` (10,122,574 B), `Tibia.spr` (1,321,752,641 B) and `things.otfi` (255 B). OB hardcodes the `Tibia.*` names and scans the folder for the `.otfi`.
```
DatSpr
  extended: true
  transparency: true
  frame-durations: true
  frame-groups: true
  metadata-controller: default
  attribute-server: tfs1.4
  metadata-file: Tibia.dat
  sprites-file: Tibia.spr
  sprite-size: 32
  sprite-data-size: 4096
```

Result validated on the current build by a full independent OB-layout parse: 52,992 / 4,296 / 3,866 / 511 physical records land on byte 10,122,574 == file size, max sprite ID 1,084,742 == spr count, all 681,433 non-null sprites exactly 1024 px and contiguous to EOF.
