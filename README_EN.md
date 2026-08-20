# A MelonLoader Mod for Extracting AES Information from a Certain Two-Character Game

English | [简体中文](README.md)

A runtime mod based on [MelonLoader](https://github.com/LavaGang/MelonLoader)
for extracting AES encryption information from a target application and
intercepting HTTP traffic from its network stack.

> This project is for educational and protocol-encryption research purposes
> only. Do not use it for any commercial or unlawful purposes.

## What It Does

KeyDumper hooks into a .NET application at runtime using
[Harmony](https://github.com/pardeike/Harmony) to:

1. **Extract AES keys** — intercepts `Net.CipherAES.Encrypt` on first call
   and dumps all instance/static fields (AES key, IV, obfuscation parameter,
   version info) to a text file.
2. **Capture HTTP requests** — hooks `HttpWebRequest` methods and
   `NetHttpClient.Request` to log URLs, request bodies, headers, user agents,
   and cookies.
3. **Inspect the network packet layer** — hooks `Net.Packet.Packet` state
   changes, `ProcImpl`, and the `Obfuscator` static method to capture
   assembled request queries and URL obfuscation inputs.
4. **Capture hash computation** — hooks `HashAlgorithm.ComputeHash` to
   intercept MD5 inputs, splitting API names from obfuscation parameters.
5. **Log token / base URI info** — hooks `OperationManager` methods related
   to access tokens and base URIs.

The mod writes all output to `key_dump.txt` (configurable) and also logs to
the MelonLoader console.

## How It Works

The target application's managed assembly loads encrypted IL from disk
but decrypts it in memory at runtime. The `Net.CipherAES` class performs
AES-CBC encryption/decryption for the application's servlet communication.
Since the keys exist in plaintext in memory during execution, KeyDumper uses
Harmony to hook the `Encrypt` method and dump the instance fields on first
invocation — no static decompilation required.

## Configuration

All configurable constants are at the top of `KeyDumper.cs`, inside the
`KeyDumperMod` class under the `CONFIGURATION` region:

| Constant | Description | Default |
|---|---|---|
| `OutPath` | Output file path | `"key_dump.txt"` (next to game exe) |
| `UrlFilterPatterns` | URL substrings to match for HTTP capture | `{ "Servlet", "servlet" }` |
| `HashMarker` | String marker in MD5 hash input (`apiName + MARKER + obfuscateParam`) | `"GameTag"` |
| `ObfuscatorFilterPatterns` | Substrings for Obfuscator prefix filter | `{ "Servlet", HashMarker, "http" }` |

Adjust these to match your target application's protocol.

## Build

### Prerequisites

- .NET Framework 4.7.2 Developer Pack (or Visual Studio with .NET desktop workload)
- .NET SDK (for `dotnet build`)

### Steps

```bash
dotnet build -c Release
```

Output: `bin/Release/KeyDumper.dll`

Copy the DLL to your target application's mods directory:

```bash
cp bin/Release/KeyDumper.dll <target_app>/Mods/
```

### Custom MelonLoader Reference

If you need to match a specific MelonLoader version installed alongside
your target application, edit `KeyDumper.csproj` and replace the
`PackageReference` entries with local `<Reference>` elements pointing to
your MelonLoader installation directory. See the comments in the `.csproj`
file for details.

## Usage

1. Ensure MelonLoader is installed for your target application.
2. Copy `KeyDumper.dll` into the mods directory.
3. Launch the application normally.
4. Trigger any network activity (login, profile refresh, etc.).
5. Open `key_dump.txt` — it will contain:
   - `Net.CipherAES` instance fields (AES key, IV, obfuscation parameter)
   - Hash computation inputs (API name + obfuscation parameter)
   - HTTP request captures (URLs, headers, bodies)
   - Net.Packet state dumps (query plaintext, assembled requests)
   - OperationManager token/baseUri captures

## Output Example

```
===== Net.CipherAES instance fields (via Encrypt) =====
  String AesKey = <32-byte key plaintext>
  String AesIV = <16-byte IV plaintext>
  String ObfuscateParam = <8-byte obfuscation parameter>
  Int32 KEY_SIZE = 32
  ...
===== Hash input captured (HashAlgorithm.ComputeHash) =====
  Full input = GetGameSettingApiGameTag8bF76dE9
  API name   = GetGameSettingApi
  ObfuscateParam (after salt) = 8bF76dE9
```

## Safety Notice

The output file (`key_dump.txt`) contains plaintext cryptographic keys.
It is intended solely for protocol analysis and personal research on
applications you own or are authorized to test. Delete the file after use.
**Keys must not leave your machine.**

## Disclaimer

This software is provided "AS IS", without warranty of any kind. The authors
are not responsible for any damage to your accounts, data, or equipment.
Use at your own risk. You are solely responsible for complying with all
applicable laws and terms of service.

## License

MIT License. See [LICENSE](LICENSE).
