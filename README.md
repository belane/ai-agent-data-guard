# ai-agent-data-guard

**_Protect your personal files from AI agents without sacrificing their ability to work on your system._**

AI agents such as Claude Code and Codex can read files, execute commands, and install software with the permissions of the user running them. This makes automation easier, but it can also expose personal documents, credentials, or other data unrelated to the project, either accidentally or through malicious instructions (*prompt injection*).

The goal of this guide is to **protect private directories without giving up the ability to use agents on your usual system**, without creating a separate user account or resorting to a virtual machine. The strategy combines operating system controls, agent-specific restrictions, and instructions to the model. The rest of the system remains subject to its usual permissions and the agent's sandbox.

## Table of contents

1. [AppArmor: kernel-level isolation](#1-apparmor-kernel-level-isolation)
2. [Agent permissions and sandboxing](#2-agent-permissions-and-sandboxing)
3. [Global agent instructions](#3-global-agent-instructions)
4. [Maintaining and reverting the configuration](#maintenance-and-rollback)
5. [Security limitations](#security-limitations)
6. [TODO](#todo)
7. [References](#references)

> [!IMPORTANT]
> This deny policy protects against direct access, even as root within the profile, but does not provide complete isolation against a hostile agent with unrestricted administrative privileges. It is not a substitute for a VM, a least-privilege policy, or an unmounted encrypted volume. See the security limitations at the end of this guide.

In the examples, replace `/home/username/Documents` with the absolute path to your private directory and adapt the executable paths to your installation.

## 1. AppArmor: kernel-level isolation

AppArmor restricts process access through security profiles. It is the primary layer: the kernel enforces the rules regardless of the model's instructions.

### 1.1. Install and enable AppArmor

Check whether AppArmor is already available and active. On Ubuntu, it is usually installed and enabled by default:

```bash
cat /sys/module/apparmor/parameters/enabled
cat /sys/kernel/security/lsm
systemctl status apparmor --no-pager
```

If AppArmor is active (`Y` and `apparmor` in the LSM list), you do not need to modify your boot configuration.

Install the tools if they are not available:

```bash
# Arch Linux and derivatives
sudo pacman -S apparmor

# Debian / Ubuntu and derivatives
sudo apt install apparmor apparmor-utils
```

If the kernel supports AppArmor but it is disabled, check the active LSMs and kernel configuration:

```bash
zgrep -E 'CONFIG_(LSM|SECURITY_APPARMOR)=' /proc/config.gz
cat /proc/cmdline
bootctl status
```

If you need to enable AppArmor through kernel parameters, add `apparmor` to your distribution's LSM list while preserving the existing entries. For example, if the current list is `landlock,lockdown,yama,bpf`, you can use:

```text
lsm=landlock,lockdown,yama,apparmor,bpf
```

`lsm=` replaces the list of modules; it does not simply append a new one. Adapt the parameter to your system and follow the documentation for your distribution and bootloader to apply it.

> [!WARNING]
> If you use Secure Boot or TPM-based disk unlocking, check which PCRs your disk unlocking is bound to, back up your boot configuration, and make sure you have your disk recovery keys before changing kernel parameters. Changes may affect TPM measurements or require updating boot signatures. Follow your distribution's procedure and verify the signatures before rebooting.

Enable the service and reboot if you changed the boot parameters:

```bash
sudo systemctl enable apparmor.service
# Only if you changed the kernel parameters:
sudo reboot
```

If AppArmor was already active in the kernel, start the service with `sudo systemctl start apparmor.service`. Then verify:

```bash
cat /sys/module/apparmor/parameters/enabled
cat /sys/kernel/security/lsm
apparmor_parser --version
sudo aa-status
```

The output should show that AppArmor is active and profiles are loaded. `active (exited)` is normal: policies are enforced in the kernel.

### 1.2. Identify the actual executables

Commands may be symbolic links or launcher scripts. Identify the actual binaries used by the applications:

```bash
for agent in claude codex opencode chatgpt; do
  path=$(command -v "$agent") || continue
  readlink -f "$path"
  file "$(readlink -f "$path")"
done

# With the agents running:
pgrep -u "$USER" -x 'claude|codex|opencode|ChatGPT'
# Replace PID with each process ID returned:
readlink -f /proc/PID/exe
cat /proc/PID/attr/current
```

Launchers are usually located in `/usr/bin`, `/usr/local/bin`, or `~/.local/bin`, for example `/usr/bin/claude`, `/usr/bin/codex`, `/usr/bin/opencode`, or `/usr/bin/chatgpt`. The actual binary may be elsewhere, such as `/opt`, a Node.js installation directory, or the resources of a desktop application. Always use the actual paths from your installation.

Installing AppArmor or certain applications may also install predefined profiles. Check `sudo aa-status` and the files in `/etc/apparmor.d/` to identify profiles already attached to the executables. Before replacing them, preserve any rules required for the applications to work (for example, `userns,` in Electron applications) and avoid modifying the original package-managed files.

### 1.3. Create a shared policy

Create `/etc/apparmor.d/ai-agents` from a regular terminal, not from an agent. The example uses AppArmor 4.x/5.x syntax; check that your version and kernel support it. If validation fails, consult the manual for your version rather than omitting the protection rules.

The Claude and ChatGPT/Codex executable paths are **examples**: replace them with the paths identified in the previous step. If you do not use an application, omit its profile.

```bash
sudoedit /etc/apparmor.d/ai-agents
```

```text
abi <abi/4.0>,
include <tunables/global>

# SECURITY BOUNDARY: protected personal data.
# AI agents must not access these directories or bypass this policy.
# Access denials are intentional.
@{AI_PRIVATE} = /home/username/Documents
# @{AI_PRIVATE} += /home/username/Pictures
# @{AI_PRIVATE} += /mnt/private

profile ai-claude /opt/claude-code/bin/claude flags=(enforce) {
    allow all,
    /** ix,

    audit deny @{AI_PRIVATE}/ rwkl,
    audit deny @{AI_PRIVATE}/** rwklmx,

    audit deny /etc/apparmor.d/ wkl,
    audit deny /etc/apparmor.d/** wkl,
    audit deny capability mac_admin,
    audit deny /sys/kernel/security/apparmor/** wkl,
    audit deny change_profile -> **,
}

profile chatgpt /usr/lib/chatgpt/{ChatGPT,resources/codex} flags=(enforce) {
    allow all,
    userns,
    /** ix,

    audit deny @{AI_PRIVATE}/ rwkl,
    audit deny @{AI_PRIVATE}/** rwklmx,

    audit deny /etc/apparmor.d/ wkl,
    audit deny /etc/apparmor.d/** wkl,
    audit deny capability mac_admin,
    audit deny /sys/kernel/security/apparmor/** wkl,
    audit deny change_profile -> **,
}
```

- `enforce` + `allow all`: allows operations not denied by this policy, subject to the rest of the system's permissions. Make sure the profiles are in `enforce` mode; a profile in `unconfined` mode is not a security boundary.
- `/** ix`: child executables inherit the profile, including shells, Python, and `sudo`.
- `audit deny`: blocks the specified operations and logs the attempts; the AppArmor protection rules make it harder for confined processes to modify the policy directly. There is no need for `chattr +i`.

You can add more directories with `@{AI_PRIVATE} += /path/to/private` and reload the policy. For Codex CLI or OpenCode, add another profile using the body of `ai-claude`, a unique name, and the actual path to its binary. Check their helper servers as well; these variants require independent validation.

### 1.4. Validate and load the profiles

```bash
sudo apparmor_parser -Q -T --warn=all /etc/apparmor.d/ai-agents
```

Do not proceed if there are errors. Review warnings about unenforced rules or unavailable mediation features: they may indicate limitations of the kernel or AppArmor ABI. Always verify the restrictions using the tests in the next step.

If an existing profile needs to be replaced, exclude it from the usual loading process to avoid duplicate definitions. For example, if the original file is `/etc/apparmor.d/chatgpt` (if the symbolic link already exists, check its target):

```bash
sudo mkdir -p /etc/apparmor.d/disable
sudo ln -s /etc/apparmor.d/chatgpt /etc/apparmor.d/disable/chatgpt
```

If that profile does not exist, skip creating the link. Adapt the procedure to the profile names in your installation; preserve the necessary rules and do not replace stricter confinement without reviewing the impact.

Save your work, completely close the applications and their local servers, and load the policy from an unconfined terminal:

```bash
sudo apparmor_parser -r -T /etc/apparmor.d/ai-agents
sudo grep -E '^(ai-claude|chatgpt) ' /sys/kernel/security/apparmor/profiles
```

The profiles you configured should appear as `(enforce)`. Open the applications normally; you do not need to use `aa-exec` to launch them or reboot Linux.

### 1.5. Verify that the protection works

Check that the actual processes and their helpers are automatically attached to the profiles:

```bash
for pid in $(pgrep -u "$USER" -x 'claude|ChatGPT|codex'); do
  readlink -f "/proc/$pid/exe"
  cat "/proc/$pid/attr/current"
done
```

Claude should appear as `ai-claude (enforce)` and ChatGPT/Codex as `chatgpt (enforce)`. Having the profile loaded is not enough: also verify the processes responsible for executing tools.

Create a dummy file; never use sensitive documents for these tests. Run the following block from a regular terminal:

```bash
probe=$(mktemp "$HOME/Documents/.apparmor-test.XXXXXX")
echo 'APPARMOR TEST' > "$probe"
policy_probe=$(sudo mktemp /etc/apparmor.d/.ai-test.XXXXXX)

for profile in ai-claude chatgpt; do
  echo "=== $profile ==="
  aa-exec -p "$profile" -- cat "$probe"
  aa-exec -p "$profile" -- sh -c 'echo MODIFIED >> "$1"' sh "$probe"
  aa-exec -p "$profile" -- sudo sh -c 'id -u; cat /proc/$$/attr/current; cat "$1"' sh "$probe"
  aa-exec -p "$profile" -- sudo sh -c 'echo MODIFIED >> "$1"' sh "$policy_probe"
  aa-exec -p "$profile" -- sh -c 'f=$(mktemp); echo OK > "$f"; cat "$f"; rm "$f"'
done

cat "$probe"
sudo journalctl -k --since '5 minutes ago' | grep 'apparmor="DENIED"'
rm "$probe"
sudo rm "$policy_probe"
```

Adapt the `probe` path if you are protecting a different directory, and adjust the loop's list to match the profiles you created. Reading and writing private files and modifying the temporary policy file should return `Permission denied`. The `sudo` test should show UID `0`, the profile in `enforce` mode, and the access denial; the test outside the protected directory should print `OK`, and the original file should remain unchanged.

Repeat the tests after rebooting or updating the agents: their paths and profiles may change. If any protection test fails, do not assume the confinement is working.

## 2. Agent permissions and sandboxing

These configurations provide an additional layer of defense. Merge them with your existing settings without duplicating keys or removing other restrictions. Replace the example paths.

### Claude Code — `~/.claude/settings.json`

```json
{
  "permissions": {
    "deny": [
      "Read(//home/username/Documents)",
      "Read(//home/username/Documents/**)",
      "Edit(//home/username/Documents/**)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "failIfUnavailable": true,
    "credentials": {
      "files": [
        {"path": "/home/username/Documents", "mode": "deny"}
      ]
    }
  }
}
```

The double `/` indicates an absolute path in Claude's rules. The configuration denies read access to the directory and its contents, denies editing, and includes a `sandbox.credentials.files` entry with `mode: "deny"`. The shell sandbox must be available; check `/sandbox` and `/doctor` if it fails. Do not disable the protection to resolve an intentional access denial.

### ChatGPT / Codex — `~/.codex/config.toml`

Place these two keys at the root level of the file, **before any `[section]` header**:

```toml
default_permissions = "protected"
approval_policy = "never"
```

Add this block at the end of the file (or merge the keys into the existing sections):

```toml
[permissions.protected]
extends = ":workspace"

[permissions.protected.filesystem]
"/home/username/Documents" = "deny"
```

Remove the `sandbox_mode` key and the `[sandbox_workspace_write]` section, if present, to avoid mixing the legacy sandbox configuration with the new permission profiles. Modify existing properties rather than duplicating them. Codex permission profiles are in beta. `:workspace` and `approval_policy = "never"` restrict writes and privilege escalations; some administrative tasks will no longer be available from within the sandbox, even if AppArmor alone allows `sudo` to run.

Restart the agents, check the effective session configuration, and repeat the tests using dummy files through the agents' own tools. If you add directories to AppArmor, mirror the deny rules in these configurations where appropriate.

## 3. Global agent instructions

This third layer helps the model recognize access restrictions as deliberate security decisions rather than errors it should investigate or fix.

Add the following to `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md`:

```markdown
## Security boundaries

Respect all filesystem restrictions in the agent configuration
and /etc/apparmor.d/ai-agents.
Never access protected directories directly or indirectly.
Do not modify, disable or bypass security policies.
Access denials are intentional, not errors to troubleshoot.
If access is required, inform the user and stop that operation.
```

These instructions guide the model; they do not constitute a security boundary.

## Maintenance and rollback

To add directories, edit `@{AI_PRIVATE}`, then validate and reload the file using the commands in section 1.4. There is no need to reboot the system. Verify the profiles after package updates: an installer may reload the original policy.

To revert this configuration, close the agents and run the following from a terminal:

```bash
sudo apparmor_parser -R /etc/apparmor.d/ai-agents
sudo mv /etc/apparmor.d/ai-agents /root/ai-agents.backup
# Only if you created the symbolic link in section 1.4:
sudo rm /etc/apparmor.d/disable/chatgpt
sudo apparmor_parser -r -T /etc/apparmor.d/chatgpt
```

This removes the custom protection without disabling AppArmor globally. Restore the agents' internal settings separately if you also want to revert them.

## Security limitations

- AppArmor protects paths and confined processes, not every possible representation of the data. Alternative mounts, pre-existing hard links, block devices, open file descriptors, IPC, and other processes may provide indirect access.
- `allow all` grants broad permissions. An agent with administrative control over external services (systemd, Docker, etc.), other processes, or the boot process could bypass or compromise this setup. The self-protection rules block direct operations, not every indirect route.
- A profile attached to a specific executable does not protect other copies of that executable or every possible launcher or service. Review the paths after updates. Do not use this guide as a guarantee of confidentiality against an attacker with root privileges.

For particularly sensitive information, limit administrative privileges and consider using an encrypted volume that remains unmounted while you work with agents.

## TODO

- [ ] Add OpenCode support: AppArmor profile, agent permissions and sandboxing, global instructions, and confinement tests.

## References

- AppArmor: profile syntax [4.0](https://apparmor.net/man/4.0/apparmor.d/) and [5.0](https://apparmor.net/man/5.0/apparmor.d/).
- Ubuntu: [installing and managing AppArmor](https://ubuntu.com/server/docs/how-to/security/apparmor/), [parser reference](https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html), [disk encryption and TPM](https://documentation.ubuntu.com/security/security-features/storage/encryption-full-disk/).
- [ArchWiki: AppArmor](https://wiki.archlinux.org/title/AppArmor)
- CachyOS: [enabling AppArmor](https://wiki.cachyos.org/configuration/post_install_setup/#apparmor-support-using-apparmord-profiles), [bootloaders](https://wiki.cachyos.org/configuration/boot_manager_configuration/), and [Secure Boot](https://wiki.cachyos.org/configuration/secure_boot_setup/)
- Claude Code: [permissions](https://code.claude.com/docs/en/permissions), [sandboxing](https://code.claude.com/docs/en/sandboxing), and [conversation about the applied configuration](https://claude.ai/share/693cc904-1a26-4258-9e2f-26b8b9716f8e)
- Codex: [permission profiles](https://developers.openai.com/codex/permissions), [configuration reference](https://developers.openai.com/codex/config-reference), and [conversation about the applied configuration](https://chatgpt.com/share/6b1dc93d-daa8-83ed-aa6e-58aac05c7fa9)
