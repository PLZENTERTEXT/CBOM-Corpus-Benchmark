# CBOM Corpus Benchmark

A small, deliberate test corpus with **42 planted cryptographic items and a known answer for each**, for checking what Cryptography Bill of Materials (CBOM) tools find. It covers source code, certificate and key files, crypto configuration files, and live TLS/SSH endpoints.

The answer key is [`GROUND_TRUTH.md`](GROUND_TRUTH.md), with a machine-readable copy in [`GROUND_TRUTH.json`](GROUND_TRUTH.json). For every item it gives the file and line, the algorithm, the key size, mode and padding, whether the item is quantum-vulnerable, and the expected NIST quantum security level.

> ⚠️ **Everything in this repository is intentionally insecure test material.** The private keys, keystores and passwords were generated only for this corpus and protect nothing. Weak crypto (MD5, SHA-1, AES-ECB, an expired certificate, a `SECLEVEL=1` cipher string) is planted on purpose. **Never reuse these keys or certificates, and never add them to a trust store.** Security scanners flagging this repository are working as intended.

## What's planted

| Area | Folder | Items | Examples |
|---|---|---|---|
| Java (JCA + BouncyCastle) | `java/` | 8 | RSA-2048 keygen, AES-256-GCM, **AES-128-ECB**, SHA-256, **MD5**, EC P-256, SHA256withECDSA, BouncyCastle AES-CBC/PKCS7 |
| Python (pyca/cryptography) | `python/` | 5 | RSA-3072, Ed25519, AES-256-CBC, **SHA-1**, PBKDF2-HMAC-SHA256 |
| Go (std lib + x/crypto) | `go/` | 5 | RSA-4096, ECDSA P-521, AES-128-CTR, SHA-256, ChaCha20-Poly1305 |
| JavaScript (node:crypto, WebCrypto, jsonwebtoken) | `js/` | 6 | AES-256-CBC, **MD5**, RSA-2048, WebCrypto AES-256-GCM, JWT RS256, JWT HS256 |
| Certificates, keys, keystores | `certs/` | 8 | RSA-2048 and ECDSA P-384 self-signed certs and keys, an **expired** cert (2020-01-01 to 2021-01-01) and its key, a PKCS#12 bundle, a JKS keystore |
| Config files | `config/` | 6 | `openssl.cnf` (MinProtocol, weak CipherString, TLS 1.3 suites, Groups with **X25519MLKEM768**), `java.security` (TLS and certpath `disabledAlgorithms`) |
| Live endpoints (Docker) | `endpoints/` | 4 | nginx TLS classic `:8443`, nginx TLS **hybrid PQC X25519MLKEM768** `:8444`, OpenSSH **PQC KEX mlkem768x25519** `:2222`, OpenSSH classic `:2223` |

Each planted line in the source code carries a neutral marker comment (`// GT-J1`, `# GT-P3`, …). The ground truth's line numbers are resolved from those markers, so they always match the files.

The keystore and PKCS#12 password is `changeit`.

## Layout

```
.
├── java/        pom.xml + src/main/java/com/example/crypto/CryptoDemo.java
├── python/      crypto_demo.py, requirements.txt
├── go/          main.go, go.mod, go.sum
├── js/          index.js, package.json, package-lock.json
├── certs/       *.crt, *.key, bundle.p12, keystore.jks
├── config/      openssl.cnf, java.security
├── endpoints/   docker-compose.yml, nginx-*.conf, sshd_*_config, Dockerfile.sshd
├── Dockerfile   builds an image containing the whole corpus (for image scanners)
├── GROUND_TRUTH.md / GROUND_TRUTH.json
└── LICENSE
```

## How to use it

### 1. Scan the files

Point a tool at the whole folder or at one language folder. For example, with cdxgen:

```bash
cbom -t java --spec-version 1.6 -o cbom-java.json java/
```

The Java project builds with `mvn package`. Some analyzers (such as the sonar-cryptography plugin) resolve types better with the compiled classes and the BouncyCastle jar.

### 2. Scan a container image

```bash
docker build -t cbom-corpus:test .
```

The image is Alpine with a JRE (so a real JDK `java.security` exists) and the corpus under `/corpus/`. Image scanners will also report the base OS's CA certificates; treat anything outside `/corpus/` as out of scope.

### 3. Scan live endpoints

```bash
cd endpoints && docker compose up -d --build
```

Every port binds to `127.0.0.1` only. Check the setup before scanning:

```bash
openssl s_client -connect 127.0.0.1:8444 -groups X25519MLKEM768 -brief </dev/null   # negotiates X25519MLKEM768
openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -brief </dev/null   # handshake failure (classic only)
ssh -vv -p 2222 probe@127.0.0.1 true 2>&1 | grep "kex: algorithm"                   # mlkem768x25519-sha256
ssh -vv -p 2223 probe@127.0.0.1 true 2>&1 | grep "kex: algorithm"                   # curve25519-sha256
```

The nginx PQC endpoint needs OpenSSL 3.5 or newer in the nginx image (current `nginx:alpine` has it). The SSH endpoints use OpenSSH 10 from `alpine:3.22`.

### 4. Score the results against the ground truth

Compare a tool's CBOM with `GROUND_TRUTH.json`:
- **True positive:** the right algorithm or asset reported in the right file.
- **False positive:** something reported that doesn't exist in the corpus.
- **Neutral:** real but unplanted sub-parts are neither, for example random-number generators, IVs, key-generator objects, or the SHA-512 inside Ed25519.

## Ground-truth format

`GROUND_TRUTH.json` has an `items` list. Each item has these fields:

| Field | Meaning |
|---|---|
| `id` | `J1`–`J8` Java, `P1`–`P5` Python, `G1`–`G6` Go (no `G4`: that marker is G3's second line), `N1`–`N6` JavaScript, `C1`–`C8` certs, `K1`–`K6` config, `E1`–`E4` endpoints |
| `cat` | `java`, `python`, `go`, `js`, `certs`, `config`, `endpoint` |
| `file`, `line` | Where the item is (`alt_line`: a second acceptable line) |
| `asset` | Expected CycloneDX `assetType`: `algorithm`, `certificate`, `related-crypto-material`, `protocol` |
| `name`, `note` | Human-readable description |
| `primitive`, `size`, `mode`, `padding`, `curve` | Expected algorithm details (`null` = not applicable or not scored) |
| `qv` | Quantum-vulnerable (breakable by Shor's algorithm) |
| `qsl` | Expected `nistQuantumSecurityLevel` (`null` = not scored) |
| `weak` | Classically weak (MD5, SHA-1, ECB, expired cert, weak cipher string) |
| `pqc` | Endpoints only: whether the endpoint offers post-quantum key exchange |
| `match`, `implies` | Regex hints that match a tool's component name to the item, and sub-parts it implies. Optional. |

**NIST quantum security level convention used:**
- RSA, EC, EdDSA and DH (breakable by Shor's algorithm) → 0.
- MD5 and SHA-1 (broken) → 0.
- AES-128 → 1; SHA-256 → 2; AES-192 → 3; SHA-384 → 4; AES-256 and ChaCha20 → 5.
- KDFs, MACs, protocols, config entries and key containers → not scored.

## Limitations

- The corpus is small, with one or two examples per pattern. It shows coverage and behavior, not statistical accuracy.
- Library internals (`node_modules`, Maven and Go dependencies) are deliberately not included. Crypto inside dependencies is out of scope.
- Some tools detect config files only by canonical names (for example `nginx.conf`, `sshd_config`). The endpoint configs here use descriptive names.
- The JavaScript `package-lock.json` is included, but `node_modules` is not installed.

## License

[MIT](LICENSE)
