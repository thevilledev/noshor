# noshor

One binary that is an SSH-2.0 client, server, and key tool, written in pure Blood 0.0.25 with post-quantum hybrid key exchange (`mlkem1024nistp384-sha384`, `mlkem768x25519-sha256`), composite post-quantum signatures (`ssh-mldsa87-p384`, `ecdsa-sha2-nistp384`), and `aes256-gcm@openssh.com`.

No independent review has been done.

## Workspace

- `core` — sans-I/O SSH protocol library (`core.wire`, `core.seal`, `core.packet`, `core.transport`, `core.kex`, `core.session`)
- `noshor` — CLI binary
- `docs/spec.md` — technical specification locked against primary RFCs/drafts and OpenSSH 10.7

## Build and Test

Requires Blood `0.0.25` and Clang 16+.

```sh
blood check
blood lint
blood test --release
blood build noshor.main -o noshor
```

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
