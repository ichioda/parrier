---
name: host_privilege_escalation
description: What to do after RCE or a shell on a host — Linux chains through SUID, sudo, capabilities, cron, and kernels; Windows paths through service misconfiguration, SeImpersonate, AlwaysInstallElevated, and credential files; plus container breakout, each chain proven with an identity proof taken before and after
mitre_attack: T1548.001, T1068, T1611
---

# Host Privilege Escalation

This skill starts at the point where you can already execute on a host: an RCE
shell, a foothold that turns SSRF into commands, or a web shell. The objective is
to move a service-context account (`www-data`, `IIS APPPOOL\...`, a container user)
up to `root`/`SYSTEM`/node level. That step is what separates "arbitrary commands
as some unprivileged user" from "the host is compromised".

Neighbouring skills fill in the edges. `rce` covers getting in, `active_directory`
covers what happens next on the identity plane, and the `kubernetes`/cloud skills
cover container and metadata chains.

Rules of engagement:

- Halt once you have proof: an `id`/`whoami` transition, or a read of a protected file.
- Never establish persistence. No accounts, no cron implants, no SSH keys.
- Favour misconfigurations over kernel exploits. A crashing kernel takes the host with it.
- Write down the precise misconfiguration so it can be fixed.

## Linux

### Enumeration (ordered by yield)

```bash
id; sudo -l                          # current identity + sudo rules
find / -perm -4000 -type f 2>/dev/null            # SUID
find / -perm -2000 -type f 2>/dev/null            # SGID
getcap -r / 2>/dev/null                           # capabilities
ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null; crontab -l
grep -r PATH /etc/cron* /etc/systemd/system/*.service 2>/dev/null
find / -user root -writable -type f 2>/dev/null | grep -vE '^/proc|^/sys|/tmp'   # root-owned files we can write
ls -la /etc/passwd /etc/shadow /etc/sudoers.d/ 2>/dev/null
uname -r; cat /etc/os-release
```

### Chains

**sudo.** Line up what `sudo -l` reports against the GTFOBins conditions
*exactly*: user, host, command, args. `sudo vim` gives `:!sh`. The
`sudo find . -exec ...` variants work the same way. `NOPASSWD` granted on an
interpreter or a package manager means root.

**SUID and SGID.** Same GTFOBins discipline. A SUID `find` takes
`find . -exec /bin/sh -p \;`. For binaries outside the usual set, run `strings` and
trace them before calling anything exploitable.

**Capabilities.** `cap_setuid` or `cap_dac_read_search` on a python/perl/ruby
interpreter is instant root either way. `cap_net_raw` on an odd binary is a thread
to pull, not a finding.

**Cron.** Look for root schedules that run scripts from writable directories, and
for scripts invoking commands found through writable `PATH=` entries (read the cron
file's `PATH=`). Also check scripts that do not exist yet: `/etc/cron.d/x` naming a
path inside a writable dir.

**Writable /etc/passwd.** Append `root2:$(openssl passwd -1 x):0:0::/root:/bin/sh`,
then `su root2`.

**systemd.** Unit files or timers you can write get executed by root at the next
trigger. An `ExecStart` inside a unit you may edit is the same door.

**Group memberships.** The `docker` group is enough:
`docker run -v /:/host -it alpine chroot /host sh`. Equivalent paths exist on
`lxd`/`disk`/`adm`.

**Kernel exploits, last resort.** Match `uname -r` down to the version. The
realistic shortlist: PwnKit (CVE-2021-4034, polkit, ≤2021 distros), Dirty Pipe
(CVE-2022-0847, 5.8–5.16.10), Looney Tunables (CVE-2023-4911, glibc ≤2.36ish),
OverlayFS (CVE-2021-3493, Ubuntu). A version that matches with no stable exploit
behind it is a *missing-patch finding*, never a proven escalation.

## Windows

Working from a Linux foothold, run enumeration over an impacket shell
(`wmiexec`/`atexec`/`smbexec`; the tooling lives under `active_directory`) or
through an authenticated WinRM session.

### Enumeration

```bat
whoami /all                        ::  token groups, privileges, integrity level
systeminfo | findstr /B /C:"OS Name" /C:"OS Version"
net user; net localgroup administrators
sc qc <service>;  wmic service get name,pathname,startmode | findstr /i "auto"
reg query HKLM\Software\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\Software\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
dir /s /b C:\Unattended.xml C:\Windows\Panther\*.xml C:\sysprep.inf 2>nul
```

### Chains

**SeImpersonatePrivilege** is what service accounts get, IIS and MSSQL included. It
opens the Potato family: GodPotato up to roughly 2022-era Windows, or
PrintSpoofer/JuicyPotato depending on build. You end up with `SYSTEM`.

**SeBackupPrivilege** lets you `reg save HKLM\SAM`/`SYSTEM` and then copy
`ntds.dit`. Pulling hashes offline is domain-dominance material
(`active_directory`).

**Service misconfigurations** come in three shapes. An unquoted `ImagePath` whose
parent directory is writable, where you drop `Program.exe`. `SERVICE_CHANGE_CONFIG`
held over a SYSTEM service: `sc config <svc> binPath= "..."` then restart. Or
writable service binaries and DLLs, checked via accesschk equivalents (`Get-Acl`,
or from the impacket side over SMB).

**AlwaysInstallElevated.** With both registry keys at 1, an MSI installs as SYSTEM:
`msiexec /quiet /qn /i pkg.msi`.

**Credential artifacts.** `Unattend.xml` and sysprep material carry passwords in
plaintext or stored for auto-logon. GPP `cpassword` blobs sit in SYSVOL and the
published key decrypts them. AutoLogon registry values, saved RDP sessions, and
credential files add to the pile.

**Scheduled tasks.** SYSTEM-run tasks whose action script or working directory is
writable.

**Kernel exploits, last resort.** Match the build number exactly, and handle them
the way you handle Linux kernels.

## Container Breakout

Starting from a shell inside a container (an RCE in a containerized app):

```bash
cat /proc/1/cgroup | head -3; ls -la /var/run/docker.sock 2>/dev/null
grep CapEff /proc/self/status          # decode: capsh --decode=<hex>
cat /proc/1/namespace/* 2>/dev/null | head -1; ls /proc/1/root 2>/dev/null
cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 20
mount | grep -E 'hostPath|/etc|/var/run'
```

**A mounted Docker socket** is the whole host: `curl --unix-socket
/var/run/docker.sock ...` to start a privileged sibling container, or the `docker`
CLI when it is present.

**A privileged container** (`CapEff` near full, no seccomp) accepts
`mknod`/`/proc/sysrq-trigger`, `nsenter` into host PIDs, and mounts of the host's
disks.

**hostPID** exposes the host filesystem through `/proc/1/root`, readable with the
container's root.

**hostPath and dangerous mounts.** `/etc`, `/var/run`, and kubelet directories that
are writable from inside.

**Kubernetes service account token.** It buys API reach from inside the pod.
Enumerate RBAC before you claim impact (pair `kubernetes`).

**Cloud metadata from a containerized app.** Chain via `ssrf` with IMDSv2 checks.
A container boundary will usually not stop traffic to 169.254.169.254.

## Testing Methodology

Fingerprint the host before choosing anything: OS, version, patch level, identity,
groups, capabilities, and whether you are inside a container.

Order the work by destructiveness. Misconfigurations first (sudo, services, cron),
then credential artifacts, and kernel exploits only when nothing else answers. Take
the first chain that works, prove it, and stop. Never stack chains and never persist.

When execution is not allowed to escalate, a data-only proof does the same job:
reading `/etc/shadow` (Linux) or the `SAM`/`SYSTEM` hives (Windows) as an
unprivileged user demonstrates the boundary failure with no state changed.

## Validation

Record identity before and after: `id` / `whoami /all` first, the escalation command,
then `id`/`whoami` (`euid=0`, `NT AUTHORITY\SYSTEM`).

Quote the misconfiguration itself. The `sudo -l` line, the SUID binary with its mode
bits, the ACE or service config, the decoded `CapEff`, the registry value.

For kernel exploits you need a version match plus exploit output. A crash with
nothing to show is a reportable DoS, not an escalation.

For data-only proofs, show the file read performed as your unprivileged identity,
alongside the file's normal permission bits.

## False Positives

GTFOBins entries are the biggest trap: a SUID or sudo entry where the actual rule
or binary conditions differ (no wildcards, command fixed with its args). Inspect the
exact rule, never just the binary name.

A kernel "vulnerable version" per some online CVE list, with no stable exploit for
that build, is a missing-patch finding. Severity comes from exposure; it is not a
proven escalation.

`getcap` output on binaries that legitimately need those capabilities (ping and
`cap_net_raw`) is noise.

Container "findings" that are really hardening invariants working as designed: no
socket, masked `/proc` entries, a read-only root FS.

A service config you can see is not one you can write. Verify with a targeted write
test, not `sc qc` output alone.

Windows privileges shown in `whoami /all` that are disabled by default and
unreachable at the current integrity level are not available to you.

## Impact

One chain and the host is gone: local secrets, credentials, and data, plus everything
the service account could reach (databases, internal APIs).

Out of a container you inherit the node: every workload on it, the kubelet, and the
node's cloud credentials. On Windows, `SYSTEM` leads to credential extraction and then
into domain attack paths (`active_directory`).

The reportable point is the change in severity. "Unprivileged RCE" becomes the
critical finding it always was.

## Tooling

Inside the sandbox: `bash`, `find`, `python3` (sockets, decoders, hash work),
`openssl`, impacket scripts (the install list is in `active_directory`), and
`trivy` (image CVEs on the container path). Pulled in on demand: `linpeas`/`winPEAS`
archives (upload, run, and read the output critically; they enumerate, you confirm)
and `capsh` (from libcap2-bin). gdb is there for crash triage. No kernel-exploit
binaries ship in the sandbox, and none belong on a client host without an explicit
go-ahead.

## Summary

Escalation exists to prove impact, not to run an operation. Fingerprint, take the
least destructive chain (sudo/SUID, then services, then credentials, with the
kernel last), prove it through an identity transition or a protected read, and stop
there. Inside a container, three doors matter: the socket, the capability set, and
the service-account token. Check all three before deciding the boundary holds.
