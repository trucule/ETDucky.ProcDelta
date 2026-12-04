# ET Ducky ProcDelta

ProcDelta is a Windows tool for differential environmental diagnosis of
application failures. You record a known-good run of an application on a
machine where it works, run the same action on a machine where it fails, and
get a deterministic report of every environmental difference between the two
runs. The report ranks the differences by how likely each one is to explain
the failure and shows the live state of each affected resource on the failing
machine.

The tool is open source under the [Apache License 2.0](LICENSE). It runs
locally. There is no AI, no cloud service, and no telemetry. The tool makes no
network connection on its own. The only outbound connections are the TCP
probes and DNS lookups during a diff, which run only when the operator enables
them. See [Network and privacy](#network-and-privacy).

## What it does

The window has three tabs. The same code also runs from a command line.

"Record" captures a baseline. Give the tool a process name or an executable to
launch, describe what you are about to do, click Start, perform the action on
a working machine, and click Stop. The tool saves a `.baseline.json` file.

"Compare" captures a run on the failing machine and diffs it against a loaded
baseline. The report lists every registry, file, network, and DNS access that
disagreed between the two runs, ranked by severity, with the live state of the
affected resource on this machine. The same tab can diff two saved baselines
without a capture, for the case where the failing machine recorded its own
baseline.

"Help" holds a primer on the workflow and the tool's limits.

From a command line, `record`, `compare`, `diff`, and `replay` run the capture
and the diff without the window, so the tool can be deployed through MECM,
Intune, or an RMM and the files collected centrally.

The diagnosis is deterministic. The diff engine applies a small set of
classification rules to per-result counts of (Kind, Target, Operation, Detail)
tuples. Nothing in the classification changes between runs.

## Why this exists

ProcDelta records the kernel's view of what the application tried to do, which
is the registry values it queried, the files it opened, the hosts it resolved
and connected to, and the success or failure status of each one. The diff
keeps only the entries that disagree with a known-good baseline. On a typical
application that list is short and points at the environmental difference an
administrator needs to fix.

Findings the tool is built to surface:

- A registry value that exists on working machines is missing on the failing
  one.
- An NTFS ACL on a known path grants Modify on the baseline and Read on the
  failing machine.
- A hostname that resolves and accepts TCP connections on the baseline fails
  on the failing machine because of a proxy rule, a DNS setting, or a
  certificate problem.
- A service or scheduled task started on the baseline and did not start on the
  failing machine.
- The application image is a different file version on the two machines.

## Download

Signed Windows executables are published on the [Releases](../../releases)
page in two forms.

`ETDucky.ProcDelta.exe` is a portable single-file build. Download it, open its
Properties, tick "Unblock" to clear the mark of the web, and run it. Nothing
is installed. Delete the file to remove it.

`ETDuckyProcDeltaSetup-<version>.exe` installs the same executable to
`C:\Program Files\ETDucky\ProcDelta` with a Start Menu shortcut and a Programs
and Features entry, for deployment tools that expect an installer. The first
line below installs silently and the second uninstalls silently.

```
ETDuckyProcDeltaSetup-<version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-
"C:\Program Files\ETDucky\ProcDelta\uninstall\unins000.exe" /VERYSILENT /NORESTART
```

Both return exit code 0 on success. A detection rule can read `DisplayVersion`
(a string such as `2.1.0`) under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{570850C8-FA20-4658-BF69-2FFA9445C6F5}_is1`
in the 64-bit registry view. `SHA256SUMS.txt` on the release has the hash of
each file.

The tool requires Administrator because kernel ETW sessions require it. The
manifest requests elevation, so Windows shows one UAC prompt at launch. An
application started through the Launch field runs at your normal integrity
level. The tool starts it through `explorer.exe` so it does not inherit the
tool's elevation.

## Build from source

Requirements: Windows 10 version 2004 (build 19041) or later, and the .NET 10
SDK.

```powershell
git clone https://github.com/trucule/ETDucky.ProcDelta.git
cd ETDucky.ProcDelta
dotnet build -c Release
```

The command below publishes a self-contained single-file executable.

```powershell
dotnet publish -c Release -r win-x64 `
  -p:SelfContained=true `
  -p:PublishSingleFile=true
```

Native libraries are not bundled for self-extraction. The csproj sets
`IncludeNativeLibrariesForSelfExtract` to false, so the executable writes
nothing to `%TEMP%` at startup. The runtime's optional native files land
beside the exe in the publish folder and are not shipped. The PDB is embedded,
so a crash log carries line numbers.

The command below runs the tests.

```powershell
dotnet test tests/ETDucky.ProcDelta.Tests/ETDucky.ProcDelta.Tests.csproj -c Release
```

Packages are restored in locked mode in CI against the committed
`packages.lock.json` files. A dependency that resolves differently from the
lock file fails the build. Update a lock file by running `dotnet restore` and
committing the result.

CI also holds the code to two more rules on every push and pull request:

- No function is above cyclomatic complexity 15. To check locally, run
  `pip install lizard` and `python tools/check-ccn.py`.
- The mutation score is at least 95 percent. Stryker.NET makes small edits to
  the logic files named in `tests/ETDucky.ProcDelta.Tests/stryker-config.json`
  and reruns the tests. An edit that no test notices counts against the score.
  The CI log names each one. To run it locally, install the tool with
  `dotnet tool install -g dotnet-stryker` and run `dotnet stryker` in the test
  project folder.

The window, the command runner, the ETW capture classes, and the code that
reads the host's registry, services, folders, and processes are not mutation
tested.

## Command line

```
ETDucky.ProcDelta.exe record  --out app.baseline.json (--pattern <names> | --launch <exe>) [--duration <sec>]
                              [--app <name>] [--action <text>] [--include-user]
ETDucky.ProcDelta.exe compare --baseline app.baseline.json --report out.md [--pattern <names> | --launch <exe>]
                              [--duration <sec>] [--json out.json] [--probe-network] [--show-values] [--fail-on-findings]
ETDucky.ProcDelta.exe diff    --baseline good.baseline.json --against broken.baseline.json --report out.md
ETDucky.ProcDelta.exe replay  --etl trace.etl --pattern <names> --out app.baseline.json
```

`--pattern` takes process names separated by `|`, with `*` and `?` wildcards.
`--launch` starts the executable after the capture is up and tracks its
process tree. The value can be a full path, a path relative to the current
directory, or a bare name such as `notepad`. A bare name is found the way the
Run dialog finds it, through PATH and the App Paths registry keys. With
`--launch` and no `--duration`, the capture ends when the launched tree has
exited. `--args` passes arguments to the launched executable. The application
then inherits the tool's elevation, which the output states.

The executable is a GUI-subsystem binary, so a console does not wait for it on
its own. Use `start /wait` from cmd or `Start-Process -Wait` from PowerShell.
Output goes to the parent console when there is one.

The exit code is 0 for success, 1 for a usage error, 2 for a failure, and 3
for findings above informational when `--fail-on-findings` is set. `record`
and `compare` need Administrator. `diff` and `replay` do not.

### Remote and unattended use

The capture is a kernel ETW session and sees every process on the machine,
whichever logon session it belongs to. The tool can therefore run from a
PowerShell remoting session, a management agent, or a scheduled task while a
user works at the desktop. Name the process with `--pattern` and set a window
with `--duration`. The user starts the application and performs the action
inside that window. Do not use `--launch` from a remote or service session,
because it starts the application in the caller's session, where nobody is.

From a remote session, `Start-Process -Wait` is required because a bare call
returns at once. The progress lines are captured with
`-RedirectStandardOutput`, since there is no console for them to attach to.

```powershell
$exe = "$env:ProgramFiles\ETDucky\ProcDelta\ETDucky.ProcDelta.exe"
$out = 'C:\ProgramData\ETDucky\ProcDelta'
New-Item -ItemType Directory -Force $out | Out-Null
$p = Start-Process $exe -Wait -PassThru -RedirectStandardOutput "$out\record.log" -ArgumentList @(
    'record',
    '--out',      "$out\app.baseline.json",
    '--pattern',  'Acrobat.exe|AcroCEF.exe',
    '--duration', '120',
    '--app',      'Acrobat',
    '--action',   '"open a PDF and print it"')
$p.ExitCode
```

`compare` takes the same shape with `--baseline`, `--report`, and `--json`.
Quote arguments that contain spaces, because `Start-Process` in Windows
PowerShell 5.1 does not add quotes. The session needs a full administrator
token. A domain administrator over WinRM has one. A local administrator
account does not unless `LocalAccountTokenFilterPolicy` is set. Without it,
`record` and `compare` exit with code 2.

Nothing from the operator's side enters the baseline. The recording user's
name is left out unless `--include-user` is given. The host recorded is the
target's. Nothing leaves the machine. The baseline and the report are
collected with the file transfer of the remoting session or the agent.

## How it works

### Capture

A WinForms shell drives a kernel ETW session with four providers enabled:

| Provider | Captured |
|---|---|
| `Microsoft-Windows-Kernel-Process` | Process start and exit, with exit code |
| `Microsoft-Windows-Kernel-FileIO` | Create and Delete, with the NTSTATUS result |
| `Microsoft-Windows-Kernel-Registry` | Query, Set, Open, Create, and Delete, with the NTSTATUS result |
| `Microsoft-Windows-Kernel-Network` | TCP connect attempts, IPv4 and IPv6 |

A second session captures five user-mode providers for application-runtime
context:

| Provider | Captured |
|---|---|
| `Microsoft-Windows-Services` | Service start and stop, SCM errors |
| `Microsoft-Windows-WinINet` | HTTP and HTTPS requests, with proxy, certificate, and connection failures. The URL is reduced to scheme, host, and path. |
| `Microsoft-Windows-CAPI2` | Certificate chain validation failures |
| `Microsoft-Windows-DNS-Client` | Name resolution results and failures. The answers key TCP targets by hostname. |
| `.NET Common Language Runtime` | Managed exceptions by type, and assembly load failures, through the typed CLR parser in TraceEvent |

Both sessions share one `ProcessTracker` and write into one `CaptureSession`,
so app-runtime accesses land in the diff beside kernel accesses. The status
line shows how many events each user-mode provider delivered and how many
events ETW dropped while the capture is running.

The kernel session is a private kernel session (System Trace Provider Group,
Windows 8 and later). It coexists with PerfView, xperf, the ET Ducky agent,
and other ETW capture tools. The host limit is 8 concurrent kernel sessions.

The `ProcessTracker` keeps the live set of tracked PIDs. A PID joins the set
when its image filename matches the operator's pattern or when its parent is
already tracked, so a service that spawns children is followed. Every event
from either session is filtered against this set before it is recorded. When a
root process joins, the tracker reads its image path and file version off the
process so the baseline carries the application version.

Paths are normalized at capture time. User profile and system folders become
tokens (`<USER>`, `<APPDATA>`, `<LOCALAPPDATA>`, `<PROGRAMFILES>`,
`<WINDOWS>`, `<SYSTEM32>`, and others) so baselines port between machines.
Generated segments become stable tokens as well. A GUID becomes `<GUID>`,
sixteen or more hex digits become `<HEX>`, and any `.tmp` file becomes
`<TMP>.tmp`. Without this a temp file created under a new random name on every
run would appear as a different dependency on every capture. Registry paths
keep their GUIDs because a CLSID is a stable identifier. The recording user's
SID under `\REGISTRY\USER` folds into `HKEY_CURRENT_USER`, and `ControlSetNNN`
folds to `CurrentControlSet`. A process start records the parent's image name.
The parent PID differs on every run and is left out of the key.

One kind of file access is dropped rather than normalized. When a compressed
system file is read for the first time since boot, the Windows Overlay Filter
opens its `:WofCompressedData` stream on the application's thread. That open
belongs to the storage stack. Whether it happens depends on what is already
cached, so it is not recorded and is removed from older baselines when they
load. The file itself is still recorded.

Network targets are recorded as `ip:port` during capture and rewritten to
`host:port` when the baseline is built, using the DNS answers seen during the
same capture. Two machines resolving the same content-delivery name receive
different addresses, and keying by hostname makes those connects comparable.

### Baseline

Events aggregate incrementally during capture by (Kind, Target, Operation,
Detail), so memory stays flat on chatty applications. Each unique combination
becomes one row with a count per distinct result, first- and last-seen offsets
measured from the first tracked access, and the image names of the processes
that made it. The file also carries the application's image path and file
version, the Windows build, and the span of tracked activity. The schema
version is 2. Version 1 files load and are upgraded in memory. A typical file
is 50 to 200 KB.

For every registry value the tracked process queries or writes, the recorder
reads the value back in user mode, hashes the stored bytes with SHA-256, and
attaches the hash and the registry type name to the entry. The value bytes are
not stored. REG_EXPAND_SZ values are hashed unexpanded, so a value such as
`%USERPROFILE%\cache` hashes the same on every machine.

### Diff

The diff engine looks up each live access in the baseline and classifies it on
per-result counts, so the outcome cannot change with the order in which
results arrived.

| Baseline | Live | Classification | Severity |
|---|---|---|---|
| ever succeeded | never succeeded | Regression | High |
| present, hash X | present, hash Y | Value drift | Medium |
| ever succeeded | missing | Missing dependency | Medium |
| not present | never succeeded | Novel failure | Low |
| succeeded on both sides, or failed on both sides | | suppressed | |

"Succeeded" follows NT_SUCCESS, which covers success and informational
statuses. One exception is documented in `ResultSemantics`: a registry
QueryValue that returns BUFFER_OVERFLOW or BUFFER_TOO_SMALL is a size probe,
the normal first half of a two-call read, and counts as a success.

The diff runs in both directions. Live accesses are classified against the
baseline, and baseline accesses with no live counterpart become missing
dependency candidates. The second pass is how a failed TCP connect surfaces:
the kernel emits connect events only for successful connections, so on the
failing machine a blocked host shows up as a baseline connect this run never
made. The second pass is phase-aware. A baseline access first seen after the
point the live run reached, plus two seconds of grace, is counted in the
report header and left out of the candidate list, so a short live run does not
report everything the baseline did later as missing.

Service lifecycle entries are transitions recorded system-wide during the
capture window. The second pass treats them as transitions. Only a service
start can be a missing dependency. A stop or a start-type change the baseline
happened to see is never one. What a missing start means depends on the state
of the service on this host at report time.

| Service state | Result |
|---|---|
| Running | The service was already up before the action and there was no start to record. The report header lists it under "Services already running". |
| Disabled or not installed | Nothing can start it, so it is a Medium candidate. |
| Stopped with an Automatic or Manual start type | The application could start it on demand and did not. The start the baseline saw may have come from something unrelated, so it is listed as informational. |

The state comes from the local Service Control Manager and the start type from
the registry. An offline diff of two baselines consults neither and keeps
every missing start at Medium.

Each candidate is enriched with what the `LiveStateInspector` finds at the
target on the failing machine at report time, which is the registry value's
type, size, and hash, a file's presence, size, and ACL, or a TCP probe to the
host and port. The TCP probe and any check of a network path run only when the
operator enables network probing. Registry value content is shown only when
the operator enables it.

Ranking is by severity, then by whether the access happened within two seconds
before a tracked root process exited, then alphabetically by target. The
near-exit marker is applied only when a root process did exit during the
capture.

### Report

The report is rendered as Markdown for export and as plain text for the
window. The header states the process pattern, the recorded action, the hosts
and Windows builds on both sides, the application image and version on both
sides with a note when they differ, both capture durations, the coverage (how
many baseline accesses this run also made, with a warning below 50 percent),
the number of baseline accesses that fell after the point this run reached,
whether a root process exited, and the positions of the network and registry
gates.

Candidates are grouped by severity and numbered. Each one shows the operation,
the per-result counts on both sides, the processes that made the access, when
the baseline first saw it, and the live state. Three or more candidates under
one registry key, folder, or host are rendered as one group with one line per
member. An informational section holds context that is not a finding on its
own. `--fail-on-findings` does not count it.

## Network and privacy

The tool makes no network connection on its own. There is no telemetry, no
update check, no crash upload, and no listener. The only code that opens a
socket is the probe in `LiveStateInspector`, which runs only while "Probe
network targets" on the Compare tab, or `--probe-network` on the command line,
is set. The same switch gates UNC paths, redirector device paths, and mapped
network drives, because opening a file on a share authenticates as the
operator. Both are off by default. The report header records their position.

A baseline is a file you may have received from someone else. Treat it as
untrusted input. With the defaults, nothing in it can make the tool connect
anywhere or print a registry value. "Show registry values in report" is off by
default. The report then shows each value's type, byte length, and SHA-256
hash, which is the same hash form the baseline carries.

A baseline contains:

- file and image paths, with user and system folders replaced by tokens and
  generated segments replaced by stable tokens
- registry key paths and value names, with the recording user's SID folded to
  `HKEY_CURRENT_USER`
- SHA-256 hashes and type names of registry values, never the content
- hosts and ports the application resolved and connected to
- URLs reduced to scheme, host, and path at capture time. Query strings,
  fragments, and userinfo are never recorded.
- .NET exception types and the names of assemblies that failed to load, never
  exception messages
- service names, certificate subjects, and process image names
- the application's image path and file version, and the Windows build
- the recording machine's hostname, and the operator's username only when
  "Include my username in the baseline" or `--include-user` is set

Before saving, the window lists entries that contain `@`, UNC paths, or paths
outside the standard Windows folders, so the operator can review them. The
exported report contains the same classes of data plus whatever live state the
enabled options allowed.

Windows may contact certificate revocation and SmartScreen services on the
first run of a signed executable. That is operating-system behavior. The only
file the tool writes without being asked is a crash log under
`%LOCALAPPDATA%\ETDucky.ProcDelta`, written only if the tool crashes.

## Architecture

```
ETDucky.ProcDelta/
|-- MainForm.cs              Three tabs: Record, Compare, Help
|-- Program.cs               Window, or Cli when arguments are given; crash log
|-- Cli.cs                   record, compare, diff, replay
|-- CliOptions.cs            Command-line parsing
|-- app.manifest             requireAdministrator
|-- app.ico
|-- Models/
|   |-- EnvironmentalAccess.cs  One observed access (registry, file, network, process)
|   |-- Baseline.cs              Serializable, schema-versioned, aggregated (v2)
|   |-- CaptureSession.cs        In-flight aggregation: per-result counts, offsets, images, DNS remap
|   `-- DiagnosisReport.cs       Output of a diff run
|-- Services/
|   |-- ProcessTracker.cs        Pattern-matched PID tracking, child follow, root image version
|   |-- ProcessLauncher.cs       Launch-and-track at the user's integrity level
|   |-- EnvironmentalCapture.cs  Kernel ETW subscriptions and per-PID filter; .etl replay
|   |-- AppRuntimeCapture.cs     User-mode providers (Services, WinINet, CAPI2, DNS-Client, CLR)
|   |-- DnsCache.cs              DNS answers seen during capture, ip:port to host:port
|   |-- ResultSemantics.cs       NT_SUCCESS, benign size probes, per-result counts
|   |-- RegistryValueCache.cs    Background read-back and SHA-256 of registry values
|   |-- RegistryPaths.cs         Hive path parsing and value bytes, shared by both sides
|   |-- TargetScrubber.cs        URL scrubbing at capture time
|   |-- HostInfo.cs              Windows build
|   |-- BaselineRecorder.cs      Aggregated session to Baseline
|   |-- BaselineLoader.cs        JSON save and load; v1 upgraded in memory
|   |-- BaselineScrubber.cs      Pre-save review for names, servers, customer paths
|   |-- DiffEngine.cs            Baseline vs live to DiagnosisReport and Markdown; offline diff
|   |-- LiveStateInspector.cs    Re-reads registry, file, and network state behind InspectOptions
|   `-- PathNormalizer.cs        Profile paths and volatile segments to portable tokens
|-- tests/
|   `-- ETDucky.ProcDelta.Tests/ xunit over every pure component, and the Stryker configuration
`-- tools/
    `-- check-ccn.py             Complexity gate run by CI
```

The project has no external services and no reference to ETDucky.Core. It
builds on its own.

## Caveats

- Windows only. ETW is a Windows subsystem.
- Administrator required. Kernel sessions cannot start otherwise.
- The host limit is 8 concurrent kernel sessions. The tool uses a private
  kernel session and coexists with other ETW capture tools. Start fails only
  when all 8 slots are in use. Sessions stranded by a crash are cleaned up at
  the next launch.
- Five user-mode providers are captured, which are Services, WinINet, CAPI2,
  DNS-Client, and the .NET CLR. WMI, Group Policy, AppX, and provider-specific
  event surfaces are not in scope.
- Baselines encode the recorder's environment. If the working machine's state
  depends on something ETW cannot see, such as an in-memory cache or a session
  token, the baseline encodes only the visible part. A machine that has just
  completed initial application setup produces the most portable baselines.
- Baselines from version 2.0.0 load, but URL targets, REG_EXPAND_SZ hashes,
  and process-start entries are recorded differently now and show as noise
  against a 2.0.0 file. Re-record them.

## Relationship to ET Ducky

ET Ducky (https://etducky.com) is a commercial endpoint management and
diagnostic agent that uses ETW on Windows and eBPF on Linux for continuous
fleet-wide kernel observability with AI-assisted root-cause analysis.
ProcDelta is the standalone, manual, single-machine version of one
investigation pattern the agent automates. The two are independent
repositories.

## License

[Apache License 2.0](LICENSE). Free for any use, commercial or otherwise, with
a patent grant and trademark protection. See LICENSE for the full terms.

Contributions submitted as pull requests are accepted under the same license.
By submitting a pull request you confirm you have the right to license your
contribution this way.

## Contributing

Pull requests are welcome. The codebase is small and the diff classification
rules are simple on purpose. Useful directions:

- Additional providers, such as WMI-Activity, Group Policy, and AppX
  deployment.
- A recorded `.etl` fixture and a replay test so the capture callbacks are
  covered end to end.
- A starter set of baselines for common enterprise applications, recorded on
  clean Windows 11 test machines.
