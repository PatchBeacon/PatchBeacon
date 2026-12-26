import unittest
from types import SimpleNamespace
from unittest.mock import patch
from patchbeacon.storage_policy import guard_storage, filesystem_report, StorageLimitReached

class StoragePolicyTests(unittest.TestCase):
    def test_absolute_and_percent_reserve(self):
        settings=SimpleNamespace(storage_paths=("/",),storage_min_free_mib=5120,storage_min_free_percent=10)
        unit=1024**2
        for capacity,available,blocked in ((50000,6000,False),(50000,5000,True),(100000,9000,True),(100000,10000,False)):
            with patch("patchbeacon.storage_policy.os.statvfs",return_value=SimpleNamespace(f_blocks=capacity,f_bavail=available,f_frsize=unit)):
                self.assertEqual(filesystem_report(settings)[0]["below_reserve"],blocked)
                if blocked:
                    with self.assertRaises(StorageLimitReached):
                        guard_storage(settings)
                else:
                    guard_storage(settings)
