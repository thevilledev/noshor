# Connecting to Hosts Named Like Subcommands

`noshor` is a single binary whose default form is `noshor [options] [user@]host [command...]`, alongside subcommands (`key`, `trust`, `login`, `probe`, `connect`, and reserved `serve`, `cp`, `version`, `help`).

If a target host (or config `Host` alias) has the same name as a subcommand — for example `serve`, `probe`, `key`, `trust`, `login`, `cp`, or `connect` — use either explicit form:

1. **Explicit `connect` subcommand**:
   ```sh
   noshor connect [options] serve [command...]
   noshor connect -v -i ~/.config/noshor/id_mldsa serve uname -a
   ```

2. **POSIX `--` option terminator**:
   ```sh
   noshor [options] -- serve [command...]
   noshor -v -i ~/.config/noshor/id_mldsa -- serve uname -a
   ```

Both forms bypass subcommand dispatch and pass the target directly to the SSH client, resolving any matching `Host` block (e.g. `Host serve`) in the `noshor` config file.
