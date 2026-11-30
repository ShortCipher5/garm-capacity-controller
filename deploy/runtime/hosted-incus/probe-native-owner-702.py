"""Validate bounded, read-only private-Unix and ZFS observations; no authority."""
import json
import pathlib
import re
import sys
import uuid


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_object(pairs):
    values = {}
    for key, value in pairs:
        check(key not in values, "duplicate JSON field")
        values[key] = value
    return values


def metadata(path):
    raw = path.read_bytes()
    check(len(raw) < 1024 * 1024, "oversized response")
    response = json.loads(raw, object_pairs_hook=unique_object)
    check(response["type"] == "sync" and response["status_code"] == 200, "unexpected envelope")
    return response["metadata"]


def quota_properties(raw, dataset):
    props = {}
    for line in raw.splitlines():
        row_name, key, value = line.split("\t")
        check(row_name == dataset and key not in props, "unexpected dataset or duplicate property")
        props[key] = value
    check(set(props) == {"guid", "type", "quota", "refquota"}, "incomplete filesystem properties")
    check(re.fullmatch(r"[1-9][0-9]*", props["guid"]) and props["type"] == "filesystem", "not a ZFS filesystem")
    return props


def validate(work, pool, name, fingerprint):
    root = metadata(work / "root.json")
    root_after = metadata(work / "root-after.json")
    env = root["environment"]
    check(root["auth"] == root_after["auth"] == "trusted" and root["api_version"] == "1.0"
          and root["api_status"] == "stable" and "instance_create_start" in root["api_extensions"],
          "unexpected API identity")
    check(env["server_clustered"] is False and env["server_version"] == "7.0.2",
          "unexpected daemon version or cluster")
    for key in ("server_name", "server_version", "driver", "driver_version", "certificate_fingerprint"):
        check(env[key] and env[key] == root_after["environment"][key], "daemon identity changed")
    check(re.fullmatch(r"[a-f0-9]{64}", env["certificate_fingerprint"]), "missing certificate identity")
    check("lxc" in map(str.strip, env["driver"].split("|")), "LXC unavailable")

    instance = metadata(work / "instance.json")
    after = metadata(work / "instance-after.json")
    for item in (instance, after):
        check((item["name"], item["type"], item["status"], item["status_code"], item["profiles"])
              == (name, "container", "Stopped", 102, []), "unexpected instance subject")
        check(item["config"] == item["expanded_config"], "config inherited or mutated")
        cfg = item["config"]
        for key, want in (("limits.cpu", "1"), ("limits.memory", "256MiB"), ("limits.memory.enforce", "hard"),
                          ("limits.memory.swap", "false"), ("security.privileged", "false"),
                          ("security.nesting", "false"), ("security.idmap.isolated", "true"),
                          ("security.guestapi", "false"), ("boot.autostart", "false"),
                          ("boot.autorestart", "false"), ("volatile.base_image", fingerprint)):
            check(cfg.get(key) == want, "stopped readback differs for " + key)
        for key in ("volatile.uuid", "volatile.uuid.generation"):
            check(str(uuid.UUID(cfg[key])) == cfg[key] and uuid.UUID(cfg[key]).int, "missing instance identity")
        devices = {"root": {"type": "disk", "path": "/", "pool": pool, "size": "256MiB"}}
        check(item["devices"] == item["expanded_devices"] == devices, "root device changed")
    check(instance["config"] == after["config"] and instance["created_at"] == after["created_at"],
          "different instance around ZFS read")

    for storage in ("pool.json", "pool-after.json"):
        data = metadata(work / storage)
        check((data["name"], data["driver"], data["status"]) == (pool, "zfs", "Created"), "unexpected pool")
        check(data["config"]["zfs.pool_name"] == pool and data["config"].get("volume.zfs.block_mode", "") in ("", "false"),
              "pool does not bind expected filesystem root")
    volume = metadata(work / "volume.json")
    check((volume["name"], volume["type"], volume["content_type"]) == (name, "container", "filesystem")
          and volume["config"].get("zfs.block_mode", "") in ("", "false"), "not a container filesystem volume")

    dataset = pool + "/containers/" + name
    props = quota_properties((work / "zfs.tsv").read_text(), dataset)
    check(props == quota_properties((work / "zfs-after.tsv").read_text(), dataset),
          "filesystem identity or quota changed during the read bracket")
    # Deliberately reject refquota-only evidence: the current owner's Reader
    # tests native quota, which covers descendants rather than just this dataset.
    print(json.dumps({"incus": env["server_version"], "driver": env["driver"], "driver_version": env["driver_version"],
                      "zfs": (work / "zfs-version").read_text().splitlines(), "quota": props["quota"], "refquota": props["refquota"],
                      "matches_existing_lxc_driver": env["driver"] == "lxc" and env["driver_version"] in ("7.0.0", "7.0.1"),
                      "private_unix_readback_only": True, "production_owner_qualified": False}, sort_keys=True))
    check(props["quota"] == str(256 << 20), "native quota does not match the requested disk bound")


if __name__ == "__main__":
    validate(pathlib.Path(sys.argv[1]), *sys.argv[2:])
