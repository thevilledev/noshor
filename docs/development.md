# Develop noshor

Follow the [build instructions](../README.md#build) first. Run these checks from the repo root before opening a PR:

```sh
blood check --frozen
blood lint --frozen
blood test --release --frozen
```

## Where to start

| Directory | What’s there |
| --- | --- |
| [core](../core/) | SSH and SFTP protocol logic without network or file I/O |
| [noshor](../noshor/) | CLI commands, file handling and client connections |
| [server](../server/) | Server event loop |
| [examples/turmur](../examples/turmur/) | Example SSH application without a shell |

## Check a change

- **Client or server:** [Run a local session](local-session.md), then [test both directions with OpenSSH](interop.md).
- **Protocol:** Find the [wire format](spec.md) and [corresponding tests](traceability.md).
- **Hardening:** [Run the fuzzer, soak test or binary algorithm checks](hardening.md).

See the [RC test results and known gaps](release-notes-0.1.0-rc1.md) and [security policy](../SECURITY.md).
