## [3.2.1] - 2026-12-15
* Update `serde_json` to 1.0.157 and `serde` to 1.0.230 to clear the RustSec advisories and yanked crates reported by the scheduled security audit.
* Upgrade `axum-server` to 0.9, `http-range-header` to 1.1, and `rcgen` to 0.14. Test and example HTTP clients use `reqwest` 0.13 with the ring provider.
* Keep ACME certificates on P-256. `rcgen` 0.14's `KeyPair::generate()` defaults to P-384, which the TLS-ALPN probe rejects.
* `AcmeConfig::lets_encrypt` returns `Result` because rustls 0.23.49 requires an explicit crypto provider.
* Prepare a version bump in a temporary worktree and fast-forward the starting branch only after the signed commit succeeds. A failed bump leaves the checkout unchanged.

## 3.2.0
* Update `libz-sys` and `url` to resolve the RustSec advisories reported by CI.
* Replace the Chrono-based ACME client with `instant-acme` and Jiff. Existing accounts and cached certificates carry over, and renewal still starts two-thirds of the way through a certificate's lifetime.
* Rust library callers of `www::tls::acme::serve` must migrate from `rustls_acme::AcmeConfig` to `www::tls::acme::AcmeConfig`. Use `AcmeConfig::lets_encrypt` for production or staging and `AcmeConfig::new` for a custom CA.
* Avoid opening the filesystem root on each nested file lookup when the ACME cache is protected. The server still checks directory identities before serving a file.
* Gate releases on the `CI OK` check for the signed candidate. `just release` publishes checksummed, attested release assets, the crate, and the container image before promoting the released commit to `main`.

## 3.1.0
* Serve file responses directly instead of through `tower-http`'s `ServeDir`, keeping validators, RFC 9110 preconditions, byte ranges and header order byte-identical.
* Collapse every per-request filesystem operation into a single resolution step and read bodies up to 256 KiB during it, removing one blocking-pool handoff per 64 KiB of body.
* Resolve on the runtime thread while the filesystem is fast, falling back to the blocking pool for one second whenever a resolution exceeds 1 ms.
* Stream larger bodies in 128 KiB chunks, chosen by measurement to keep the memory a slow client can pin close to the smallest chunk size, and report a truncated file as an error instead of a short but successful response.
* Drop validators instead of panicking when a file's modification time cannot be represented as an HTTP date.
* Ignore an unsatisfiable or malformed `Range` when `If-Range` does not match, instead of answering `416`.
* Ignore a `Range` whose unit is not `bytes` instead of answering `416`, serve the whole representation for a suffix range longer than the file, and reject every byte range against a zero-length file.
* Combine repeated `If-Match` and `If-None-Match` field lines, and treat a present-but-empty one as a list that nothing matches.
* Return `500` instead of dropping the connection if a resolution panics.
* Cancel a queued chunk read when the client disconnects mid-response.
* Cap the memory streaming bodies may hold at 64 MiB in total, falling back to 16 KiB chunks past it so slow readers cannot pin memory in proportion to their connection count.
* Cap concurrent inline resolutions at half the runtime workers so a filesystem that never answers cannot pin every worker.
* Benchmark side by side against any prebuilt server with `--server LABEL=PATH`, isolate the load generator from the server's SMT siblings, and exclude samples with errors from published medians.

## 3.0.1
* Add grcov source coverage, local just recipes, and CI coverage reports.
* Add configurable `--bind` address selection with dual-stack default behavior.
* Enable TCP_NODELAY on accepted HTTP and HTTPS connections and add Rust-only local benchmarks.
* Replace external ACME test tooling with a Rust-native CA covering TLS-ALPN-01, renewal, persistence, and failure recovery.
* Remove remaining Go development tooling and migration notes.
* Harden ACME cache and file serving against cache-path races using pinned directory descriptors.
* Reuse authorized file handles and cached metadata for streaming and conditional responses.
* Correct If-Range fallback, ignore Range on HEAD, and serve full responses for unsupported multiple ranges.
* Preserve symlink MIME types, unreadable-file listings, and 404 responses for unsupported file types.

## 3.0.0
* Replace the Go server with a Rust implementation using the modular CLI architecture.
* Preserve the existing flags, directory browsing, file streaming, and HTTPS modes.
* Add persistent private ACME storage, atomic cache writes, and --cert-cache.
* Add --acme-staging and automated TLS-ALPN issuance, idle renewal, restart, and CA outage tests.
* Generate localhost certificates with correct DNS and IP subject alternative names.
* Add graceful signal shutdown and Cargo-based builds for the existing release architectures.
* Add just recipes, strict lint checks, Rustls dependency checks, and static x86_64/ARM64 RPM/DEB packages.

## 2.0.5
* Update Go version and GitHub workflows

## 2.0.4
* Update dependencies

## 2.0.0
* Issue ECC (Elliptic-curve cryptography) for self-signed certificate `www -s localhost -p 8080`
