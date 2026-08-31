#  Secure Chat Application

## Group Members
* Tanishq Srivastava (2405168) - server + concurrency
* Swayam Ranjan Mohanty (2405167) - client + cipher
* Sai Arpit Panda (2405145) - file transfer + testing

## How to Build
Requires `gcc` and POSIX threads (already present on Linux/WSL).

```bash
make            # builds ./server and ./client
make clean      # removes binaries and any received_* files
```

## How to Run
```bash
./server 8080
```
```bash
./client 127.0.0.1 8080
```

Run a few clients in separate terminals. Each one registers first:
```
REGISTER sumo KEY 7f3a9c
```
Then, at the prompt:
```
SEND TO monk: Hello, There!
SENDFILE TO monk: notes.txt
LIST
QUIT
```

## Cipher Choice
We went with **Repeating-Key XOR**.

- Encrypt and decrypt are the same operation (`a ^ key ^ key == a`), so
  there's only one function to get right instead of two.
- It works on raw bytes, so it doesn't care whether it's encrypting a chat
  line or the bytes of a `.txt` file — no special handling needed for
  either case, unlike Vigenère which is really defined over letters.

**Known weakness:** because the key repeats every `keylen` bytes, an
attacker with enough ciphertext can estimate the key length (Kasiski
examination) and then break each of the `keylen` interleaved byte-streams
with ordinary frequency analysis. It also has no integrity check — flipping
a ciphertext bit flips the same bit in the plaintext, silently. Fine for
this assignment, not for anything real.

The key from `REGISTER ... KEY <key>` is used as-is (its raw ASCII bytes),
not hex-decoded, so `KEY 7f3a9c` is a 6-byte key, not 3 bytes.

## Design Notes

**Hop-by-hop, not end-to-end.** The server decrypts an incoming message
with the sender's key and re-encrypts it with the recipient's key before
forwarding, so it briefly holds the plaintext in memory. A compromised
server could read everything passing through it. True end-to-end
encryption would mean the two clients agree on a shared key directly
(e.g. via Diffie–Hellman) without the server ever seeing it, and only
the two endpoints ever touch the plaintext. We didn't implement that here.

**REGISTER is the one plaintext exception.** The server can't decrypt a
message before it knows the key, so the very first frame from a new
connection has to be sent in the clear. Everything after that — including
the REGISTERED/ERROR reply — is encrypted with the key just proposed.

**Framing.** Every message on the wire is sent as
`<decimal length>\n<that many bytes>`. This is needed because ciphertext
(and file content) can contain any byte, including `\n`, so a plain
line-based protocol would break. File transfers use the same idea for
the payload: `SENDFILE TO monk notes.txt 142\n<142 bytes>`.

**Concurrency.** One thread per connection. A mutex guards the shared
client table; each client also has its own send lock so two threads
relaying to the same recipient can't interleave bytes on that socket.
Threads were simpler to reason about here than an event loop, given how
few, low-traffic clients this assignment needs.

**File size cap.** Files over 1 MB are rejected client-side before
anything is sent, so the whole file can be read into memory and sent as
one frame — no chunking.

## Known Limitations
- Not end-to-end encrypted (see above).
- Repeating-key XOR is not secure for real use.
- No password/identity check on REGISTER — usernames aren't authenticated.
- 1 MB file size cap, no streaming for larger files.
- Offline recipients get an error; messages aren't queued.
- Fixed-size client table (64 slots); a 65th client is rejected.

## Testing
Checked manually:
- 3+ clients registered and chatting concurrently, messages routed only
  to the intended recipient.
- Duplicate `REGISTER` rejected.
- `SEND TO` an offline user rejected.
- Killing a client mid-session — server keeps running, other clients
  unaffected.
- Garbage bytes and malformed commands (`SEND monk Hello`, `BLAHBLAH`)
  handled with an `ERROR`, server doesn't crash.
- Two clients with different keys — Wireshark shows different ciphertext
  on each leg for the same underlying message.
- `xor_crypt` round-trips empty, short, long, and special-character input.
- Small `.txt` file transferred and comes back byte-identical.
- Both a relative filename and a full path work for `SENDFILE`.
- Missing file and oversized (>1MB) file both rejected cleanly.