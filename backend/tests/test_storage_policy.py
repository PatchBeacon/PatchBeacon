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

    def test_small_tmpfs_does_not_block_healthy_database_volume(self):
        unit=1024**2
        settings=SimpleNamespace(storage_paths=("/",),storage_min_free_mib=5120,storage_min_free_percent=10)
        values={"/":(104560,89430),"/var/lib/postgresql":(104560,89430),"/tmp":(3712,3711)}
        def stat(path):
            capacity,available=values[str(path)]
            return SimpleNamespace(f_blocks=capacity,f_bavail=available,f_frsize=unit)
        with patch("patchbeacon.storage_policy.Path.is_dir",return_value=True),patch("patchbeacon.storage_policy.os.statvfs",side_effect=stat):
            rows={r["path"]:r for r in filesystem_report(settings)}
            self.assertEqual(rows["/tmp"]["kind"],"temporary")
            self.assertEqual(rows["/tmp"]["reserve_bytes"],int(3712*unit/10))
            self.assertFalse(rows["/tmp"]["below_reserve"])
            guard_storage(settings)
            values["/tmp"]=(3712,100)
            with self.assertRaises(StorageLimitReached):
                guard_storage(settings)
            values["/tmp"]=(3712,3711)
            values["/var/lib/postgresql"]=(104560,10000)
            with self.assertRaises(StorageLimitReached):
                guard_storage(settings)
            values["/var/lib/postgresql"]=(104560,89430)
            settings.storage_paths=("/", "/tmp")
            self.assertTrue(next(r for r in filesystem_report(settings) if r["path"]=="/tmp")["below_reserve"])
            with self.assertRaises(StorageLimitReached):
                guard_storage(settings)
