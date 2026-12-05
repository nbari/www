# Working on www

## Correctness and performance

- Trace a change from the CLI or library entry point through the code that serves the request. Preserve documented behavior for existing clients and data, including certificates and account keys written by older releases.
- Keep HTTP semantics consistent across GET, HEAD, conditional requests, and ranges. Check the status, headers, and exact body length. A truncated file or an I/O failure during streaming must reach the client as an error.
- Treat allocations, filesystem calls, blocking work on Tokio threads, and memory retained by slow clients as part of the cost of serving a file. Preserve the bounded streaming budget and the fallback for slow filesystems.
- Measure changes to request handling or TLS against the starting commit. Build both binaries in release mode with the same toolchain. Use the same files, CPU allocation, concurrency, and client settings. Warm up, alternate the order, and repeat. Record errors, throughput, and tail latency. Use CPU or memory measurements when the change targets those costs.
- Use the benchmark in `examples/bench.rs` through `just bench`. Pass a baseline with `--server baseline=/path/to/www`. Pick workloads that exercise the change. Localhost HTTPS uses a different acceptor from domain HTTPS, and keep-alive can hide handshake costs. Report the workload, observed variation, and any regression.

## Rust coding style and naming conventions

- Write safe Rust throughout this repository, including tests, examples, and build scripts. The manifest sets `unsafe_code = "forbid"`. Use safe standard library or `rustix` APIs for filesystem and socket operations. This rule also applies to performance optimizations.
- Use Rust 2024 and the repository's `rustfmt` defaults. Group imports from the same crate. Keep changes compatible with the minimum Rust version declared in `Cargo.toml`.
- Use `snake_case` for files, modules, functions, methods, fields, and variables. Use `UpperCamelCase` for types, traits, and enum variants, and `SCREAMING_SNAKE_CASE` for constants and statics. Name predicates for the question they answer, such as `is_denied`. Name tests for observable behavior, such as `cached_certificate_survives_restart`.
- Return `Result` for fallible work. Propagate errors with `?`, preserve meaningful `io::ErrorKind` values, and add context where the caller can act on it. Avoid `unwrap()`, `expect()`, explicit panics, and unchecked indexing. Prefer pattern matching, slice methods, or `get()`. Tests can return `Result` and use assertions for the behavior under test.
- Treat compiler warnings and the Clippy `all` and `pedantic` groups as errors. Address lint findings in the implementation. Preserve the configured lint levels. Keep lock guards out of `.await` points and move blocking work off executor threads when it can stall other connections.
- Keep each function and module focused on one responsibility. Give public items one canonical import path. Use named types for state and enums for distinct modes. Prefer native `async fn` in traits and concrete types where dynamic dispatch provides no benefit.
- Document the contract of a public API, including errors, resource ownership, and non-obvious invariants. Keep units in identifiers when the type does not express them, for example `size_bytes` or `latency_ms`. Use `Duration` for elapsed time and timers.

## Files, TLS, and recovery

- Keep path resolution and cache access tied to the opened filesystem objects. Review the rename and symlink cases whenever changing the document root, cache exclusion, or directory traversal. Preserve the documented behavior of ordinary symlinks.
- Keep TLS verification enabled and use the established Rustls and ACME primitives. Keep account keys and private certificate material inside the private cache and out of logs. Challenge connections must finish at the TLS layer.
- Certificate renewal must run on an idle server. Test restart with a populated cache, CA failure during renewal, continued serving with the current certificate, and recovery when the CA returns. Check task cancellation and handshake timeouts when altering the accept path.

## Implementing and verifying changes

- Keep the diff focused on the requested behavior. Use existing abstractions when they preserve the relevant guarantees. Document non-obvious invariants where the code enforces them.
- Extend the closest regression test for a changed boundary or failure mode. Exercise the real entry point and assert the result a caller observes. For a bug fix, demonstrate the failure on the previous implementation when practical.
- Run `just test` for formatting, Clippy, the Rustls dependency check, and the test suites. Run `just msrv` and `cargo audit` for dependency changes. Use the locked dependency graph when building release artifacts.
- Use `just acme` for certificate lifecycle integration. The live staging check is opt-in and needs a configured domain and external ingress probe. Record which checks ran and which still require hosted CI or external infrastructure.
- Keep the README and man page aligned with CLI changes. Follow the signed bump, CI gate, and publication procedure in [RELEASING.md](RELEASING.md).

## Commits and review

Use short, plain imperative commit subjects. Omit conventional commit prefixes and scopes. Explain user-visible changes and give reviewers enough evidence to reproduce correctness and performance claims. Follow the project's human review and authorship requirements in [AI_POLICY.md](AI_POLICY.md).
