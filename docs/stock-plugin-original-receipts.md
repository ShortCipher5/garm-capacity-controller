# Original operation receipts for the stock plugin

A plugin request may have a running instance, even though its client missed
the response. To acknowledge that original create, the gateway can collect a
journal entry from an authenticated original operation and reobserve its exact
instance UUID, generation, birth time and controller/pool/request binding.

The additional Incus **7.0.2** adapter covers only a pinned standalone daemon,
a named project, and a container. Its public reader performs GETs only. The
[hosted experiment](https://github.com/ShortCipher5/garm-capacity-controller/actions/runs/46416118219)
exercised the create and delete operation IDs and exact project-qualified resource
paths against a disposable daemon. The Go regression tests additionally require
controller tags, resource bounds, original-root pin, and unchanged incarnation.
Other versions, the default project on 7.0.2, VMs and malformed or conflicting
observations are not covered by this adapter. No server upgrade is done here.

When a *durably acknowledged* delete is retried after a process restart, the
gateway can read its original operation UUID on the original route even if the
guest no longer exists. A verified terminal response is recorded as operation
history only; a purged operation, wrong scope, or unknown dispatch stays held.
There is no retry of a destructive operation and no release of its slot.

This does not enable stock stop/delete, register a slot reuse source, qualify
storage reclamation or establish job-completion/old-writer fences. In particular
Incus [resolves a delete by name](https://github.com/lxc/incus/blob/01f81e5e607bbb5818410318e4b3496ad1820824/cmd/incusd/instance_delete.go#L52-L101);
an operation success or post-delete 404 does not prove the original incarnation
was safely retired.
