# Reference build for limited command execution. Runtime verification is separate.
FROM ubuntu@sha256:561618e2c15bf2397621dd04f96926663a3b5616c189cf7e38db7e82f5c538ea
RUN test "$(cat /sys/fs/cgroup/memory.max)" = 536870912 \
    && test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0 \
    && test "$(cat /sys/fs/cgroup/cpu.max)" = '100000 100000' \
    && printf '%s\n' \
    'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu/' \
    'Suites: noble noble-updates' 'Components: main universe' \
    'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' '' \
    'Types: deb' 'URIs: http://security.ubuntu.com/ubuntu/' \
    'Suites: noble-security' 'Components: main universe' \
    'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
    > /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 strace \
    && mkdir -p /opt/agentguard \
    && dpkg-query -W > /opt/agentguard/packages.txt \
    && sha256sum /usr/bin/python3 /usr/bin/strace /bin/bash > /opt/agentguard/binaries.sha256 \
    && rm -rf /var/lib/apt/lists/*
COPY receiver.py /opt/agentguard/receiver.py
USER 1000:1000
WORKDIR /tmp
# The host selects explicit, fixed commands. No runtime download/startup script.
CMD ["/bin/true"]
