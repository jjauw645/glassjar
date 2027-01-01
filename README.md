# Glassjar

**See what changes when your coding agent updates or runs.**

Glassjar checks local executables for possible telemetry indicators and
watches processes and network connections while you work. The dashboard
runs in your browser. No account, background service or administrator access
is required.

**Fedora 44 · x86-64 · Early preview 0.1.0**

[Get started](#get-started) · [Walkthrough](#first-run) · [Read the evidence](#what-the-evidence-means) · [Privacy](#privacy-and-history)

![Glassjar showing two indicators from an offline file check](docs/images/monitoring.png)

*An offline check of a Claude Code executable found an analytics pattern
and a diagnostics address. These matches alone cannot tell you whether
the code ran or anything was sent.*

## Get started

This preview was tested on Fedora 44 KDE with a desktop browser and
`xdg-open`. Other platforms are untested.

Under **Releases**, open **v0.1.0** and download the Fedora archive and
`SHA256SUMS.txt` into the same directory. In that directory, run

```sh
sha256sum --check SHA256SUMS.txt
```

Continue only if the archive reports **OK**. Extract it in a fresh directory
and start the dashboard.

```sh
tar -xzf glassjar-0.1.0-fedora-x86_64.tar.gz
./glassjar-0.1.0-fedora-x86_64/glassjar
```

<details>
<summary>Optional · Install the glassjar command</summary>

If `~/.local/bin` is on your `PATH` and you have no existing Glassjar
installation, run this from the download directory.

```sh
install -Dm755 ./glassjar-0.1.0-fedora-x86_64/glassjar "$HOME/.local/bin/glassjar"
glassjar
```

</details>

<details>
<summary>Build from source</summary>

Use a recent stable Rust toolchain and a linker. From the source directory,
run the following commands. Cargo may download dependencies.

```sh
cargo build --locked --release
./target/release/glassjar
```

</details>

## First run

Glassjar opens your default browser and runs a local server on
`127.0.0.1` at a temporary port. Keep the terminal open. No service is required.

1. Select **+** beside **Agents**. Paste the full path to a dedicated agent
   executable. Choosing a shared shell or interpreter can include unrelated processes.
2. Select **Start monitoring**, then launch your agent normally.
3. Open **Indicators** to inspect matches. Its red count shows matching rows.
   Select a row for the file, evidence and original record. Under **Network**,
   filter by peer. **Pause feed** freezes the display while recording continues.
4. Use **•••** beside an agent to pause, resume or remove it. Removing an
   agent keeps its history. Pausing or removing the last active agent stops monitoring.

Closing the tab leaves the server running. Reopen the printed private
`live.html` file to reconnect. If automatic opening is unavailable, use
`glassjar serve` and open the printed file yourself.
**Ctrl+C** in the server terminal stops the dashboard and its own watcher.
A separately started watcher keeps running.

<details>
<summary>See the first run in four screenshots</summary>

**1. Open Glassjar.** Keep the terminal running while using the dashboard.

![Terminal opening the private dashboard](docs/images/glassjar.png)

**2. Add an executable.** The path here belongs to the isolated demo computer.
Use the path on your own machine.

![Add agent dialog with the demo executable path](docs/images/add.png)

**3. Start monitoring.** Adding a program does not launch it. After starting
monitoring, launch the agent normally in another terminal.

![A selected executable ready for monitoring](docs/images/ready.png)

**4. Check Processes.** To demonstrate the live watcher offline, we added a
separate three-second timer. Glassjar recorded it appearing and disappearing.
The earlier Claude Code example shows a file inspection only.

![Processes filter showing Seen and Gone for demo-timer](docs/images/processes.png)

</details>

## Other commands from a source build

```sh
./target/release/glassjar audit /usr/bin/true
./target/release/glassjar html /usr/bin/true
./target/release/glassjar --help
cargo test --locked
```

The example inspects a local executable without launching it. `html` writes
a private offline snapshot. `open` also opens it. `glassjar status` prints a terminal summary.
Piping or redirecting `glassjar` also prints the summary. Use
`glassjar live` to explicitly open the browser. Use `scan` to save and compare complete
file checks. A failed check leaves the previous baseline intact.

## What the evidence means

Choose an agent and select **Oldest first** to follow events in order.

- **Indicators** shows patterns found in files. Select an amber row to see
  the matched terms and an explanation. For example, **Possible usage analytics**
  means the same file contains `trackevent`, `session_id` and `device_id`.
  These are names in the file. They can appear in unused code or documentation.
- **Processes** shows when an agent or child process was first seen or was
  no longer visible. Search for its session identifier to follow the same run.
- **Network** shows the protocol, IP address and port of a connected peer.
  For example, `tcp 127.0.0.1:8080` is a connection on this computer.
  The log does not show message contents, direction or bytes transferred.
- **Gaps** shows where checks were incomplete. A quiet log during a gap
  cannot rule out activity.

Select **Original** under **Raw log record** to see the saved line. Each line
contains the event time (Unix seconds), agent path, event kind and details.
The dashboard displays times in your local time zone.

For scripts, `audit` returns 0 for a complete inspection, including one with
matches. It returns 77 if any requested inspection was incomplete. A clean
result covers only known patterns in the files inspected.

The watcher samples visible same-user processes and sockets roughly twice
per second. It checks selected files at startup, after detected metadata
changes and about every 15 minutes. Brief connections, scripts, inaccessible
processes and other network namespaces can escape observation. A peer may
be incoming or inherited. Neither a match nor a peer proves data was sent.

## Privacy and history

Glassjar runs locally without analytics or a cloud account. It records
paths, findings, times, process IDs and numeric peers in
`~/.local/state/glassjar/`. It does not record packet contents,
prompts or command arguments. Files are unencrypted. Other programs running
as your user can read them. Keep the private launcher and snapshots local.

**History** defaults to 180 days. Enter a positive whole number of days or
choose **Forever**. Cleanup runs when the dashboard or watcher starts, hourly
during monitoring, on a saved scan and when you save the setting.
**Clear all events** asks for confirmation and covers every agent, including
events outside the displayed 4 MiB or 10,000 lines. Baselines, settings,
saved snapshots and other copies remain separate.

## Removal

Stop the server and watcher. If you enabled the optional user service,
disable and stop it first. The included unit expects a saved selection and
a binary at `~/.local/bin/glassjar`. Remove any installed unit and
binary, then remove the build directory. Keep the state directory to retain
your history or delete it separately to discard local records and settings.
