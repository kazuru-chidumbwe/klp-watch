# klp-watch as a container image

The image holds the statically linked release binary and the licences, nothing else, so it runs the same bytes as the
.deb, the .rpm and the tarball. Make it from a release tarball, with podman or docker:

```bash
scripts/build-container.sh klp-watch-0.5.0-x86_64-linux.tar.gz        # makes klp-watch:0.5.0
```

klp-watch watches the host's kernel, so the container needs the host's process ids and the capabilities to load the
eBPF programs. Everything else can be taken away:

```bash
sudo podman run -d --name klp-watch --read-only --network none --pid host \
	--cap-drop all --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN --cap-add SYS_RESOURCE \
	--cap-add DAC_READ_SEARCH --cap-add SYS_PTRACE --security-opt no-new-privileges \
	klp-watch:0.5.0 agent --stacks
```

Alerts and events go to the container's log (`podman logs klp-watch`). For metrics or webhooks, give it a network or a
volume as well.

## What the default AppArmor profile takes away

On Debian and Ubuntu, podman's default AppArmor profile keeps a container from reading other processes. klp-watch still
reports every event and names the task that holds a transition, with the function it sleeps in, because those come from
the kernel through eBPF. It cannot read that task's kernel stack or wait channel: the stack is missing and the wait
channel reads `0`. To have them, add:

```bash
	--security-opt apparmor=unconfined --security-opt unmask=ALL
```

Tested with podman 5.4 on Debian 13, beside the same binary running on the host. SELinux hosts and docker have not been
tested.
