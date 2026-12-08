"""Exercise one emitted synthetic #510 archive pair through the #508 held reader.

Run only from a review composition containing both lanes. This neither imports
an Incus image nor executes guest content.
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest

from test_assemble import AssemblyV3Test


class EmittedV3Continuity(AssemblyV3Test):
    def runTest(self):
        emitted = self.build()
        self.preflight(emitted)
        env = dict(os.environ, GARM_SYNTHETIC_V3_PAIR=str(self.root), GOTOOLCHAIN="local",
                   GOPROXY="off", GOSUMDB="off", GOWORK="off", GOFLAGS="")
        checked = subprocess.run(
            ["go", "test", "-count=1", "-timeout=30s", "-v",
             "-tags=garm_protected_layout_v3_fixture,garm_protected_layout_v3_composed_fixture",
             "-run=^TestSyntheticV3EmittedPairHeldRoot$", "./internal/protectedboot"],
            cwd=Path(__file__).resolve().parents[3], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=150,
        )
        sys.stdout.write(checked.stdout)
        self.assertEqual(checked.returncode, 0)
        self.assertIn("--- PASS: TestSyntheticV3EmittedPairHeldRoot (", checked.stdout)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(EmittedV3Continuity())
    sys.exit(not result.wasSuccessful())
