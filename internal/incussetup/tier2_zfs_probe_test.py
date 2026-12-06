"""Pure fixture tests. No binaries, root commands, SSH, or live Incus."""
import unittest
from unittest.mock import patch
import tier2_zfs_probe as probe

class Tier2FixedProbeTest(unittest.TestCase):
    def test_imported_inventory_binds_pool_load_lifetime_and_dataset(self):
        pools=b"runners\t100\t911\tONLINE\toff\n"
        data=(b"runners\t101\tfilesystem\toff\n"
              b"runners/guests\t102\tfilesystem\toff\n"
              b"runners/block\t103\tvolume\t-\n")
        got=probe.imported_pools(pools,pools,data)
        self.assertEqual(got[0]["guid"],"100")
        self.assertEqual(got[0]["datasets"][1]["guid"],"102")
        self.assertTrue(got[0]["datasets"][2]["read_only"])
        for foreign in (pools.replace(b"911",b"912"),pools.replace(b"100",b"199")):
            with self.assertRaises(probe.Withheld):
                probe.imported_pools(pools,foreign,data)
        for bad in (data[:-1],data.replace(b"runners/guests",b"foreign/guests"),
                    data.replace(b"102",b"101"),data.replace(b"runners/guests",b"runners/../foreign")):
            with self.assertRaises(probe.Withheld):
                probe.imported_pools(pools,pools,bad)
        self.assertEqual(probe.imported_pools(b"",b"",b""),[])

    def test_root_incusevidence_uses_fixed_reads_and_exact_identity(self):
        cert="b"*64
        before={"environment":{"certificate_fingerprint":cert,"server_version":"7.0.2","server_clustered":False}}
        pools=[{"name":"default","status":"Created","driver":"zfs","config":{"zfs.pool_name":"runners/guests","source":"runners/guests"}}]
        profile={"name":"default","devices":{"root":{"type":"disk","path":"/","pool":"default"}}}
        expect={"/1.0":before,"/1.0/profiles/default":profile,"/1.0/storage-pools?recursion=1":pools}
        reads=[]
        def fetch(endpoint):
            reads.append(endpoint)
            return expect[endpoint]
        challenge={"incus_certificate_sha256":cert,"root_driver":"zfs"}
        self.assertEqual(probe.read_incus_root(fetch,challenge,"7.0.2"),
                         {"pool":"default","driver":"zfs","state":"created","dataset":"runners/guests"})
        self.assertEqual(reads,["/1.0","/1.0/profiles/default","/1.0/storage-pools?recursion=1","/1.0"])
        for source in ("/dev/disk/by-id/no-read","runners/other","runners/../foreign"):
            pools[0]["config"]["source"]=source
            with self.assertRaises(probe.Withheld):
                probe.read_incus_root(fetch,challenge,"7.0.2")
        with self.assertRaises(probe.Withheld):
            probe.read_incus_root(fetch,{**challenge,"incus_certificate_sha256":"c"*64},"7.0.2")

    def test_unloaded_and_missing_tooling_never_runs_inventory_command(self):
        def protected(path,*_args):
            if path=="/etc/machine-id":
                return 42,object()
            raise FileNotFoundError()
        with (patch.object(probe,"protected_file",protected),patch.object(probe.os,"close"),
              patch.object(probe,"module_state",return_value="unloaded"),
              patch.object(probe,"run_list",side_effect=AssertionError("must not run"))):
            evidence=probe.probe({"incus_state":"missing"},"",{"machine_id_sha256":"a","zpool_sha256":"b","zfs_sha256":"c"},10)
        self.assertEqual(evidence,{"tools":"absent","module":"unloaded","imported":"unavailable","importables":"not_observed","pools":[]})

    def test_active_module_uses_only_fixed_already_imported_inventory(self):
        seen=[]
        def fake_read(_fd,_stat,role,_deadline):
            seen.append(role)
            return (b"runners\t100\t911\tONLINE\toff\n" if role==0 else
                    b"runners\t101\tfilesystem\toff\n")
        with (patch.object(probe,"protected_file",return_value=(42,object())),patch.object(probe.os,"close"),
              patch.object(probe,"module_state",return_value="loaded"),
              patch.object(probe,"run_list",side_effect=fake_read)):
            evidence=probe.probe({"incus_state":"pristine"},"",{"machine_id_sha256":"a","zpool_sha256":"b","zfs_sha256":"c"},10)
        self.assertEqual(seen,[0,1,0,1,0])
        self.assertEqual(probe.POOL_ARGS,("list","-H","-p","-o","name,guid,load_guid,health,readonly"))
        self.assertEqual(probe.DATASET_ARGS,("list","-H","-p","-t","filesystem,volume","-o","name,guid,type,readonly"))
        self.assertEqual(evidence["importables"],"not_observed")
        self.assertEqual(evidence["pools"][0]["guid"],"100")

if __name__=="__main__":
    unittest.main()
