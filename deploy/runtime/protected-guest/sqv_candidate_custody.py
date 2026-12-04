"""One no-launch custody scope for the exact SQV candidate.

The outer ELF graph and sealed descriptors use the same bounded immutable byte
snapshot. The inner archive and three input descriptors belong to the same
scope as the offline plan. Paths and descriptor numbers do not confer authority:
this performs no loader resolution, execution, containment, or verification.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import islice

from sqv_dynamic_closure import ReviewedDynamicGraph, check_candidate_dynamic_graph
from sqv_dynamic_helper import BorrowedDynamicBwrap, _DSO_LIMIT, stage_candidate_dynamic_bwrap
from sqv_isolated_plan import (
    BWRAP, BWRAP_SHA256, MANIFEST_SHA256, PLATFORM, ROOTFS_SHA256, HandoffPlan, compile_plan,
)
from sqv_staging_fds import Transport, stage_candidate


@dataclass(frozen=True, slots=True)
class BorrowedSQVCustody:
    outer_graph: ReviewedDynamicGraph
    outer: BorrowedDynamicBwrap
    inner: Transport
    plan: HandoffPlan


@contextmanager
def hold_candidate_sqv(
    outer_manifest, outer_files, outer_aliases, inner_archive, inner_manifest, *,
    outer_manifest_sha256, outer_aliases_sha256, policy, keyring, envelope,
    reference_time, not_before, not_after, policy_as_of, threshold,
):
    """Borrow one candidate, only until normal or exceptional context exit.

    The caller supplies independently reviewed outer artifact/alias pins and
    controls the raw inputs and local descriptor custody. Never close/reuse
    borrowed integers or retain them across the context. Inner input bytes
    are bounded and sealed, not authenticated here. The plan's BWRAP argv[0]
    remains a logical label, not permission to resolve or execute that path.
    """
    if type(outer_files) is not dict or not 3 <= len(outer_files) <= _DSO_LIMIT + 2:
        raise ValueError("invalid outer SQV snapshot size or type")
    limit = _DSO_LIMIT + 2
    # Bound the copy itself and reject non-builtin keys before rehashing them.
    try:
        entries = tuple(islice(outer_files.items(), limit + 1))
    except RuntimeError as exc:
        raise ValueError("outer SQV inventory changed during snapshot") from exc
    if not 3 <= len(entries) <= limit:
        raise ValueError("invalid outer SQV snapshot size")
    if any(type(path) is not str or type(raw) is not bytes for path, raw in entries):
        raise ValueError("outer SQV snapshot requires immutable byte values")
    snapshot = dict(entries)
    graph = check_candidate_dynamic_graph(
        outer_manifest, snapshot, outer_aliases,
        manifest_sha256=outer_manifest_sha256, aliases_sha256=outer_aliases_sha256,
    )
    with ExitStack() as stack:
        outer = stack.enter_context(stage_candidate_dynamic_bwrap(
            outer_manifest, snapshot, manifest_sha256=outer_manifest_sha256,
        ))
        outer_files_held = ((BWRAP, outer.launcher_fd), outer.interpreter, *outer.dependencies)
        if (outer.interpreter[0] != graph.interpreter_path
                or tuple(path for path, _ in outer_files_held) != tuple(path for path, _ in graph.objects)):
            raise ValueError("staged outer SQV inventory differs from checked graph")
        inner = stack.enter_context(stage_candidate(
            inner_archive, inner_manifest, policy=policy, keyring=keyring, envelope=envelope,
        ))
        held = inner.borrow_handoff()
        descriptors = (*(fd for _, fd in outer_files_held), *held.pass_fds, inner.cleartext_reader_fd)
        if (any(type(fd) is not int or not 3 <= fd < (1 << 31) for fd in descriptors)
                or len(set(descriptors)) != len(descriptors)):
            raise ValueError("invalid or aliased SQV custody descriptors")
        plan = compile_plan(
            platform=PLATFORM, helper_sha256=BWRAP_SHA256, manifest_sha256=MANIFEST_SHA256,
            archive_sha256=ROOTFS_SHA256, runtime_fds=dict(held.runtime_fds), policy_fd=held.policy_fd,
            keyring_fd=held.keyring_fd, envelope_fd=held.envelope_fd, cleartext_writer_fd=held.cleartext_writer_fd,
            reference_time=reference_time, not_before=not_before, not_after=not_after,
            policy_as_of=policy_as_of, threshold=threshold,
        )
        if len(plan.pass_fds) != len(held.pass_fds) or set(plan.pass_fds) != set(held.pass_fds):
            raise ValueError("SQV plan differs from held inner handoff")
        yield BorrowedSQVCustody(graph, outer, inner, plan)
