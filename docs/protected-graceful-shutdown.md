# Protected guest graceful shutdown (dormant)

The two protected PID1 entrypoints now retain SIGTERM, SIGINT and SIGHUP without
forwarding them to jobs. SIGPWR records a pending halt request. The process may
return successfully only after all descendants have been reaped, the exact
single supported eth0 interface has been observed down, and the terminal root
journal record has been durably written. A request arriving before that point
waits; it does not cancel a running job. Failures leave PID1 alive and keep the
signal shield installed. No forced-stop fallback is supplied.

This matches the default LXC halt signal. Pinned Incus v6.0.4 delegates graceful
shutdown to liblxc and waits for its stop hook:
https://github.com/lxc/incus/blob/v6.0.4/internal/server/instance/drivers/driver_lxc.go#L2731-L2833
Pinned LXC v6.0.4 implements its halt default in lxccontainer.c:
https://github.com/lxc/lxc/blob/v6.0.4/src/lxc/lxccontainer.c
An image/domain with a different halt signal is unsupported until explicitly
qualified; timeout is not permission to force-stop or release capacity.

Both boot paths use the same one-shot journal consumption and finalization.
A disposable subprocess regression delivers real SIGPWR while an adopted
orphan is blocked, checks that network closure and terminal publication have
not run, then releases it. It also exercises interface-still-up and interrupted
journal publication, and confirms a second launch cannot consume the retained
incarnation marker. This regression uses controlled interface readback, not a
real network device. On a development kernel that permits user/PID namespaces,
it can additionally be run with the fixture as actual PID1:

```sh
CAPACITY_PROTECTED_LIFECYCLE_PID_NAMESPACE=1 go test -race ./internal/protectedinit -run '^TestLocalProtectedLifecycle$'
```

This tests local kernel reaping, halt ordering and the retained one-shot
marker, not the full Incus boot, an external accepted-work/reconnect fence,
host-wide containment, or release. A disappeared or externally rolled-back
journal is not valid restart evidence. The unqualified journal format and all
production retirement restrictions are unchanged.
