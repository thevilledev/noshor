# Connect to OpenSSH

These examples use [the local build](../README.md#build) and an OpenSSH 10.7 server. Replace `alice` and `server.example` with your account and host. For a nonstandard port, pass `-p PORT` to `probe`, `trust add`, the client and `cp`.

## 1. Verify the server

```sh
./noshor-bin probe server.example
```

Ask the administrator for the host fingerprint over a separate trusted channel. Compare it with the probe output. If they match, replace the quoted value below with the full fingerprint, including `SHA256:` or `SHA384:`.

```sh
./noshor-bin trust add server.example --fingerprint 'SHA256:REPLACE_ME'
./noshor-bin trust list
```

If the key changes, stop and confirm the rotation with the administrator. Only then remove the old entry with `./noshor-bin trust rm server.example` and repeat the verification.

Already trust this host in OpenSSH? Instead of adding it manually, import supported entries:

```sh
./noshor-bin trust import ~/.ssh/known_hosts
```

Check the import report for skipped entries. The default store is `~/.config/noshor/known_hosts` (or `$XDG_CONFIG_HOME/noshor/known_hosts` if set). Use `--trust-file PATH` to keep a separate store.

## 2. Create a user key

Skip this step if you already have a [supported key](compatibility.md). The new private key is **unencrypted** and readable only by its owner (mode `0600`).

```sh
mkdir -p ~/.config/noshor
./noshor-bin key new -f ~/.config/noshor/id_mldsa -C "me@workstation"
./noshor-bin key check ~/.config/noshor/id_mldsa
./noshor-bin key show ~/.config/noshor/id_mldsa.pub
```

Have the administrator append **only the contents of `id_mldsa.pub`** to `~/.ssh/authorized_keys` for your remote account.

## 3. Open a shell or run a command

```sh
./noshor-bin -i ~/.config/noshor/id_mldsa alice@server.example
./noshor-bin -i ~/.config/noshor/id_mldsa alice@server.example uname -a
```

Add `-v` to see the negotiated algorithms. noshor reads its own config, not `~/.ssh/config`. Use `-F PATH` to select a config file. For a host called `serve` or `cp`, use [explicit connect syntax](cli-hosts.md).

## Copy files

Use `host:path` for the remote side. The first command uploads a file. The second downloads a directory.

```sh
./noshor-bin cp -i ~/.config/noshor/id_mldsa local.txt alice@server.example:local.txt
./noshor-bin cp -r -i ~/.config/noshor/id_mldsa alice@server.example:logs ./logs
```

## Use a passphrase with ssh-agent

noshor cannot read an encrypted private key directly. Use OpenSSH 10.7 to add a passphrase and load the key into an agent. Skip `ssh-agent -s` if you already have an agent running.

```sh
ssh-keygen -p -f ~/.config/noshor/id_mldsa
eval "$(ssh-agent -s)"
ssh-add ~/.config/noshor/id_mldsa
./noshor-bin --agent alice@server.example
```

After encryption, replace `-i ~/.config/noshor/id_mldsa` with `--agent` in the client and copy commands.
