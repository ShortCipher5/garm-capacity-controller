import hashlib
import io
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest

from stage_debian_runtime import normalize


class ProjectTest(unittest.TestCase):
    def test_exact_projection_and_controls(self):
        with TemporaryDirectory() as temp:
            d=Path(temp)
            def make(rows):
                a=d/'base.tar'
                with tarfile.open(a, 'w') as t:
                    for n,kind,data,mode in rows:
                        i=tarfile.TarInfo(n); i.mode=mode
                        if kind == 'file':
                            i.size=len(data)
                            t.addfile(i,io.BytesIO(data))
                        else:
                            i.type=kind
                            i.linkname=data
                            t.addfile(i)
                return a, hashlib.sha256(a.read_bytes()).hexdigest()
            rows=[('usr/bin/bash','file',b'bash',0o755),
                  ('usr/bin/dash',tarfile.LNKTYPE,'./usr/bin/bash',0o755),
                  ('usr/bin/sh',tarfile.SYMTYPE,'/usr/bin/dash',0o777),
                  ('bin',tarfile.SYMTYPE,'usr/bin',0o777),
                  ('usr',tarfile.DIRTYPE,'',0o755),
                  ('usr/sbin',tarfile.DIRTYPE,'',0o755),
                  ('sbin',tarfile.SYMTYPE,'usr/sbin',0o777),
                  ('usr/bin/which',tarfile.SYMTYPE,'/etc/alternatives/which',0o777),
                  ('etc/alternatives/which',tarfile.SYMTYPE,'/usr/bin/which.debianutils',0o777),
                  ('usr/bin/which.debianutils','file',b'which',0o755),
                  ('usr/lib/ssl/private',tarfile.SYMTYPE,'/etc/ssl/private',0o777),
                  ('dev/null',tarfile.CHRTYPE,'',0o666)]
            a,h=make(rows)
            def project(name,pin=h):
                return normalize(a,d/name,expected=pin,expected_sizes={a.stat().st_size})
            self.assertEqual(project('ready')['regular'],3)
            root=d/'ready/root'
            self.assertEqual((root/'bin/sh').read_bytes(),b'bash')
            self.assertNotEqual((root/'bin/bash').stat().st_ino,(root/'bin/dash').stat().st_ino)
            self.assertFalse((root/'dev').exists())
            self.assertTrue((root/'sbin').is_dir())
            self.assertEqual(list((root/'sbin').iterdir()),[])
            self.assertEqual((root/'bin/which').read_bytes(),b'which')
            self.assertFalse((root/'usr/lib/ssl/private').is_symlink())
            for bad_row in (None, ('usr/sbin',tarfile.SYMTYPE,'/usr/bin',0o777),
                            ('usr/sbin',tarfile.DIRTYPE,'',0o777)):
                broken = [r for r in rows if r[0] != 'usr/sbin']
                if bad_row is not None:
                    broken.append(bad_row)
                a,h=make(broken)
                with self.assertRaisesRegex(ValueError,'unsafe source usr/sbin'):
                    project('bad-sbin',h)
            with self.assertRaisesRegex(ValueError,'reviewed input pin'):
                project('bad-pin','0'*64)
            for bad, reason in [
                (('usr/bin/git',tarfile.CHRTYPE,'',0o666),'unsafe selected'),
                (('usr/bin/git',tarfile.SYMTYPE,'../../../bin/git',0o777),'escapes'),
                (('usr/bin/git',tarfile.SYMTYPE,'/dev/null',0o777),'runtime-only'),
                (('usr/bin/git','file',b'git',0o4755),'unsafe selected'),
            ]:
                a,h=make(rows+[bad])
                with self.assertRaisesRegex(ValueError,reason):
                    project('refused',h)
                self.assertFalse((d/'refused').exists())
