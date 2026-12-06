"""One pinned SSH read-only probe. Not a device discovery or apply tool."""
import hashlib
import http.client
import json
import os
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

PROTOCOL = "garm-tier2-zfs-ssh-read-only/v1"
TOOL_PATH = ("/usr/sbin/zpool", "/usr/sbin/zfs")
POOL_ARGS = ("list", "-H", "-p", "-o", "name,guid,load_guid,health,readonly")
DATASET_ARGS = ("list", "-H", "-p", "-t", "filesystem,volume", "-o", "name,guid,type,readonly")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,62}")
DS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}")
DRIVER = re.compile(r"[a-z][a-z0-9-]{0,31}")
PIN = re.compile(r"[a-f0-9]{64}")
HEALTH = {"ONLINE", "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED", "SUSPENDED", "UNKNOWN"}
INCUS_SOCKET = "/var/lib/incus/unix.socket"
WIRE_MAX = 8192
OUTPUT_MAX = 16000

class Withheld(Exception):
    pass

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Withheld()
        result[key] = value
    return result

def decode(data):
    return json.loads(data, object_pairs_hook=unique_pairs)

def owned_dir(path):
    while True:
        s = os.lstat(path)
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise Withheld()
        if path == "/":
            return
        path = os.path.dirname(path)

def same(before, after):
    return (before.st_dev, before.st_ino, before.st_size, before.st_mode, before.st_uid,
            before.st_nlink, before.st_mtime_ns, before.st_ctime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mode, after.st_uid,
            after.st_nlink, after.st_mtime_ns, after.st_ctime_ns)

def protected_file(path, expected, limit, deadline, executable=False):
    owned_dir(os.path.dirname(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or
                before.st_mode & 0o7022 or not 0 < before.st_size <= limit or
                (executable and not before.st_mode & 0o111)):
            raise Withheld()
        digest = hashlib.sha256()
        pos = 0
        while pos < before.st_size:
            remaining(deadline)
            data = os.pread(fd, min(262144, before.st_size-pos), pos)
            if not data:
                raise Withheld()
            digest.update(data)
            pos += len(data)
        if (digest.hexdigest() != expected or not same(before, os.fstat(fd)) or
                not same(before, os.lstat(path))):
            raise Withheld()
        return fd, before
    except BaseException:
        os.close(fd)
        raise

def module_state():
    try:
        owned_dir("/sys/module")
        module = os.lstat("/sys/module/zfs")
    except FileNotFoundError:
        return "unloaded" if os.path.isdir("/sys/module") and not os.path.lexists("/dev/zfs") else "unknown"
    try:
        dev = os.lstat("/dev/zfs")
    except OSError:
        return "unknown"
    return "loaded" if stat.S_ISDIR(module.st_mode) and module.st_uid == 0 and stat.S_ISCHR(dev.st_mode) and dev.st_uid == 0 else "unknown"

def remaining(deadline):
    left = deadline-time.monotonic()
    if left <= 0:
        raise Withheld()
    return left

def run_list(fd, before, role, deadline):
    args = POOL_ARGS if role == 0 else DATASET_ARGS
    binary = "/proc/self/fd/" + str(fd)
    if module_state()!="loaded" or not same(before, os.fstat(fd)):
        raise Withheld()
    # OpenZFS can otherwise search PATH for modprobe during initialization.
    # The non-directory PATH has no executable lookup or empty/cwd element.
    proc = subprocess.Popen(["zpool" if role == 0 else "zfs", *args], executable=binary,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"LANG":"C","LC_ALL":"C","PATH":"/dev/null","ZFS_MODULE_TIMEOUT":"0"}, cwd="/", close_fds=True, pass_fds=(fd,), start_new_session=True)
    try:
        output = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.select(remaining(deadline)):
                block = os.read(proc.stdout.fileno(), min(4096,OUTPUT_MAX-len(output)+1))
                if not block:
                    break
                output.extend(block)
                if len(output)>OUTPUT_MAX:
                    raise Withheld()
            else:
                raise Withheld()
        if proc.wait(timeout=remaining(deadline)) != 0 or not same(before,os.fstat(fd)) or module_state()!="loaded":
            raise Withheld()
        return bytes(output)
    except BaseException:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=1)
        raise
    finally:
        proc.stdout.close()

def guid(s):
    return bool(re.fullmatch(r"[1-9][0-9]{0,19}",s)) and int(s)<2**64

def dataset(pool,name):
    if name == pool:
        return True
    prefix=pool+"/"
    return len(name)<=256 and name.startswith(prefix) and all(DS.fullmatch(p) for p in name[len(prefix):].split("/"))

def rows(raw,width):
    if not raw:
        return []
    if len(raw)>OUTPUT_MAX or not raw.endswith(b"\n"):
        raise Withheld()
    lines=raw[:-1].decode("ascii").split("\n")
    if len(lines)>32:
        raise Withheld()
    parsed=[line.split("\t") for line in lines]
    if any(len(row)!=width for row in parsed):
        raise Withheld()
    return parsed

def imported_pools(pool_before,pool_after,dataset_rows):
    # Same imported lifetime, not merely the same persistent pool GUID.
    if pool_before!=pool_after:
        raise Withheld()
    by_name={}
    numbers=set()
    for name, pool_guid, load_guid, health, readonly in rows(pool_before,5):
        if (not NAME.fullmatch(name) or name in by_name or not guid(pool_guid) or not guid(load_guid) or
                pool_guid in numbers or health not in HEALTH or readonly not in ("on","off")):
            raise Withheld()
        numbers.add(pool_guid)
        by_name[name]={"name":name,"guid":pool_guid,"health":health,"read_only":readonly=="on",
                       "datasets_complete":True,"datasets":[]}
    seen=set()
    for name, ds_guid, kind, readonly in rows(dataset_rows,4):
        top=name.split("/",1)[0]
        if (top not in by_name or not dataset(top,name) or name in seen or not guid(ds_guid) or
                ds_guid in numbers or kind not in ("filesystem","volume") or
                (readonly not in ("on","off") and not (kind=="volume" and readonly=="-"))):
            raise Withheld()
        seen.add(name)
        numbers.add(ds_guid)
        by_name[top]["datasets"].append({"name":name,"guid":ds_guid,"kind":kind,"read_only":readonly!="off"})
    if any(name not in seen for name in by_name):
        raise Withheld()
    return list(by_name.values())

def socket_identity():
    owned_dir(os.path.dirname(INCUS_SOCKET))
    s=os.lstat(INCUS_SOCKET)
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o002:
        raise Withheld()
    return (s.st_dev,s.st_ino)

class LocalIncus(http.client.HTTPConnection):
    def __init__(self, deadline, identity, peer):
        super().__init__("incus",timeout=min(2,remaining(deadline)))
        self.identity,self.peer,self.deadline=identity,peer,deadline

    def connect(self):
        sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            sock.settimeout(min(2,remaining(self.deadline)))
            sock.connect(INCUS_SOCKET)
            pid,uid,_=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if socket_identity()!=self.identity or uid!=0 or pid<=1 or self.peer not in (None,pid):
                raise Withheld()
            self.peer=pid
            self.sock=sock
        except BaseException:
            sock.close()
            raise

    def fixed_get(self, endpoint):
        self.request("GET", endpoint, headers={"Connection":"close"})
        with self.getresponse() as response:
            body=response.read(131073)
            if len(body)>131072 or response.status!=200 or socket_identity()!=self.identity:
                raise Withheld()
        data=decode(body)
        if data.get("type")!="sync" or data.get("status_code")!=200:
            raise Withheld()
        return data["metadata"]

def read_incus_root(fetch, challenge, version):
    want=(challenge["incus_certificate_sha256"],version)
    def check():
        info=fetch("/1.0")["environment"]
        if (info.get("certificate_fingerprint"),info.get("server_version"))!=want or info.get("server_clustered") is not False:
            raise Withheld()
    check()
    profile=fetch("/1.0/profiles/default")
    pools=fetch("/1.0/storage-pools?recursion=1")
    root=[v.get("pool") for v in profile["devices"].values() if v.get("type")=="disk" and v.get("path")=="/"]
    if profile.get("name")!="default" or len(root)!=1 or not isinstance(root[0],str) or not NAME.fullmatch(root[0]):
        raise Withheld()
    found=[p for p in pools if p.get("name")==root[0]]
    if len(found)!=1 or found[0].get("status")!="Created":
        raise Withheld()
    pool=found[0]
    driver=pool.get("driver")
    if not isinstance(driver,str) or not DRIVER.fullmatch(driver) or driver!=challenge["root_driver"]:
        raise Withheld()
    check()
    result={"pool":root[0],"driver":driver,"state":"created"}
    if driver=="zfs":
        config=pool["config"]
        backing=config.get("zfs.pool_name")
        # Only an explicit name is accepted, and a separate property may not
        # describe an ambiguous loop file, block path or another dataset.
        source=config.get("source")
        if not isinstance(backing,str) or source!=backing:
            raise Withheld()
        name=backing.split("/",1)[0]
        if not NAME.fullmatch(name) or not dataset(name,backing):
            raise Withheld()
        result["dataset"]=backing
    return result

def bounded_incus_root(conn, challenge, version, deadline):
    def expired(_sig,_frame):
        raise Withheld()
    original=signal.signal(signal.SIGALRM,expired)
    try:
        signal.setitimer(signal.ITIMER_REAL,remaining(deadline))
        return read_incus_root(conn.fixed_get,challenge,version)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,original)
        conn.close()

def probe(challenge, version, policy, deadline):
    handles=[]
    conn=None
    try:
        fd,_=protected_file("/etc/machine-id",policy["machine_id_sha256"],128,deadline)
        os.close(fd)
        if challenge["incus_state"]=="configured":
            conn=LocalIncus(deadline,socket_identity(),None)
            original_root=bounded_incus_root(conn,challenge,version,deadline)
        seen=[]
        for i,key in enumerate(("zpool_sha256","zfs_sha256")):
            try:
                fd,before=protected_file(TOOL_PATH[i],policy[key],64<<20,deadline,True)
                handles.append((fd,before))
                seen.append("present")
            except FileNotFoundError:
                seen.append("absent")
            except (OSError,Withheld):
                seen.append("unverified")
        tools="present" if seen==["present","present"] else "absent" if seen==["absent","absent"] else "partial"
        module=module_state()
        out={"tools":tools,"module":module,"imported":"unavailable","importables":"not_observed","pools":[]}
        if tools=="present" and module=="loaded":
            try:
                before=run_list(*handles[0],0,deadline)
                datasets=run_list(*handles[1],1,deadline) if before else b""
                middle=run_list(*handles[0],0,deadline)
                if before!=middle:
                    raise Withheld()
                if before and run_list(*handles[1],1,deadline)!=datasets:
                    raise Withheld()
                after=run_list(*handles[0],0,deadline)
                out["pools"]=imported_pools(before,after,datasets)
                out["imported"]="complete"
            except (OSError,ValueError,Withheld,subprocess.SubprocessError):
                out["imported"]="partial"
        if conn is not None:
            confirmed_root=bounded_incus_root(conn,challenge,version,deadline)
            if confirmed_root!=original_root:
                raise Withheld()
            out["incus_root"]=confirmed_root
        return out
    finally:
        if conn is not None:
            conn.close()
        for fd,_ in handles:
            os.close(fd)

def main():
    if os.geteuid()!=0:
        raise Withheld()
    raw=sys.stdin.buffer.read(WIRE_MAX+1)
    if not 0<len(raw)<=WIRE_MAX:
        raise Withheld()
    request=decode(raw)
    if set(request)!={"protocol","challenge","incus_version","policy"} or request["protocol"]!=PROTOCOL:
        raise Withheld()
    c=request["challenge"]
    if c.get("protocol")!="garm-tier2-storage-observation/v1" or not PIN.fullmatch(c.get("observation_nonce","")):
        raise Withheld()
    now=int(time.time()*1000)
    start,end=c.get("not_before_unix_ms"),c.get("expires_unix_ms")
    if type(start)!=int or type(end)!=int or not start<=now<end or end-start>10000:
        raise Withheld()
    p=request["policy"]
    if set(p)!={"machine_id_sha256","zpool_sha256","zfs_sha256"} or not all(
            type(v)==str and PIN.fullmatch(v) and v!="0"*64 for v in p.values()) or p["zpool_sha256"]==p["zfs_sha256"]:
        raise Withheld()
    deadline=time.monotonic()+min(7,(end-now)/1000)
    inv=probe(c,request["incus_version"],p,deadline)
    remaining(deadline)
    output=json.dumps({"protocol":PROTOCOL,"request_sha256":hashlib.sha256(raw).hexdigest(),"inventory":inv},
                      separators=(",",":"),ensure_ascii=True)
    if len(output)>OUTPUT_MAX:
        raise Withheld()
    sys.stdout.write(output)

if __name__=="__main__":
    try:
        main()
    except (Withheld, OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException, subprocess.SubprocessError):
        sys.exit(2)
