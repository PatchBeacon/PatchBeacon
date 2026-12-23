import subprocess
import unittest
from patchbeacon.installed_integrity import audit_inventory,audit_package
from patchbeacon.linux_inventory import detect_distribution,Package

class InstalledIntegrityTests(unittest.TestCase):
    def test_native_commands(self):
        for distro,package,expected in (
            ("ID=debian\nVERSION_ID=12",Package("openssl","1","amd64"),("dpkg","--verify","openssl:amd64")),
            ("ID=rhel\nVERSION_ID=7.9",Package("openssl","1","x86_64"),("rpm","-V","--noscripts","--nodeps","openssl.x86_64")),
            ("ID=arch",Package("openssl","1"),("pacman","-Qkk","openssl"))):
            d=detect_distribution(distro)
            def run(args):
                self.assertEqual(args[4:],expected)
                out="openssl: 5 total files, 0 altered files\n" if d.family=="pacman" else ""
                return out+"\n@@PB_VERIFY_EXIT@@0\n"
            self.assertEqual(audit_package(run,d,package),("NO_DIFFERENCES_REPORTED",0))

    def test_no_false_success(self):
        d=detect_distribution("ID=debian\nVERSION_ID=12")
        p=Package("openssl","1","amd64")
        for raw,want in (("??5?????? /usr/bin/openssl\n\n@@PB_VERIFY_EXIT@@0\n","DIFFERENCE_OR_UNREADABLE"),
                         ("permission denied\n\n@@PB_VERIFY_EXIT@@1\n","DIFFERENCE_OR_UNREADABLE"),
                         ("command missing\n\n@@PB_VERIFY_EXIT@@127\n","UNKNOWN"),
                         ("unexpected","UNKNOWN")):
            self.assertEqual(audit_package(lambda _:raw,d,p)[0],want)
        def fail(_):
            raise subprocess.TimeoutExpired("ssh",120)
        self.assertEqual(audit_package(fail,d,p)[0],"UNKNOWN")
        self.assertEqual(audit_inventory(lambda _:"",d,[p,p],1)["results"][0]["status"],"UNKNOWN")
        self.assertEqual(audit_inventory(lambda _:"",d,[p,p],1)["unexamined"],1)

    def test_pacman_summary(self):
        d=detect_distribution("ID=arch")
        p=Package("openssl","1")
        self.assertEqual(audit_package(lambda _:"openssl: 5 total files, 1 altered files\n\n@@PB_VERIFY_EXIT@@1\n",d,p)[0],"DIFFERENCE_OR_UNREADABLE")
        self.assertEqual(audit_package(lambda _:"openssl: 0 total files, 0 altered files\n\n@@PB_VERIFY_EXIT@@0\n",d,p)[0],"UNKNOWN")
