# Browser sandbox configuration

`seccomp_profile.upstream.json` is copied without changes from Playwright 1.63.0:
https://raw.githubusercontent.com/microsoft/playwright/v1.63.0/utils/docker/seccomp_profile.json

SHA-256: `cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849`.
The upstream Apache 2.0 license is retained as `LICENSE.playwright`.

`seccomp_profile.json` derives from that file by adding one unconditional
`chroot` allow rule. Chromium uses chroot after creating its user namespace;
the upstream capability-conditioned rule does not apply with container
capabilities dropped. Actual startup reproduced that denial. The default
action remains `SCMP_ACT_ERRNO`; no other syscall rules are changed.
Derived SHA-256: `96d96d46b8040089a1e1ddee84f30aee1a76a961ee75917c8bc82381258075e6`.

The browser-only PID ceiling is192, including Linux threads. A three-page
isolated fixture observed104, while32 prevented Chromium from starting.
The container retains1GiB memory and1 CPU. General execution limits and
the16-PID ceiling on each capacity reservation remain unchanged.

This profile is used only for AgentGuard's separately owned browser container.
It keeps the default deny action and permits the namespace operations required
by Chromium's own sandbox. It does not change the host's system policy.
Container network isolation, non-root execution, memory/PID limits and actual
cleanup must also be independently verified before opening this capability.
