"""Linux package inventory and matching tests."""
from dataclasses import replace
from functools import partial
import unittest
from patchbeacon.linux_inventory import detect_distribution, parse_packages, Package
from patchbeacon.linux_versions import compare_versions
from patchbeacon.package_matching import Rule, Status, FixAvailability, evaluate
from patchbeacon.linux_sources import debian_rules, arch_rules

class LinuxTests(unittest.TestCase):
    def test_all_distro_ids(self):
        expected = {"debian":"deb", "ubuntu":"deb", "kali":"deb",
                    "opensuse-leap":"rpm", "opensuse-tumbleweed":"rpm", "sles":"rpm",
                    "rhel":"rpm", "fedora":"rpm", "rocky":"rpm", "almalinux":"rpm",
                    "arch":"pacman", "manjaro":"pacman"}
        for identifier, family in expected.items():
            with self.subTest(distro=identifier):
                version = {"debian":"12","ubuntu":"24.04","opensuse-leap":"15.6","sles":"15.6","fedora":"42"}.get(identifier, "9")
                if identifier in ("manjaro","arch","kali","opensuse-tumbleweed"):
                    version = ""
                distro = detect_distribution(f'ID="{identifier}"\nVERSION_ID="{version}"\nID_LIKE="rhel"')
                self.assertEqual(distro.family, family)
                self.assertEqual(distro.variant, identifier)
        with self.assertRaises(ValueError):
            detect_distribution("ID=unknown\nID_LIKE=debian\nVERSION_ID=12")

    def test_inventory(self):
        packages = parse_packages("deb", "ii \tlibssl3\t3.0.2-1+b1\tamd64\topenssl\t3.0.2-1\nrc \told\t1\tall\told\t1\n")
        self.assertEqual(len(packages), 1)
        self.assertEqual(packages[0].source_version, "3.0.2-1")
        self.assertEqual(parse_packages("rpm", "openssl\t1\t3.0.7\t4.el9\tx86_64\topenssl-3.0.7-4.el9.src.rpm\tRed Hat\n")[0].version, "1:3.0.7-4.el9")
        self.assertEqual(parse_packages("pacman", "linux 6.12.1.arch1-1\n")[0].name, "linux")

    def test_native_order(self):
        cases = [
            ("deb", "1:1.0-1", "2.0-1", 1),
            ("deb", "1.0~rc1-1", "1.0-1", -1),
            ("deb", "3.0.2-1+deb12u10", "3.0.2-1+deb12u2", 1),
            ("rpm", "1:1.0-1.el9", "0:9.0-1.el9", 1),
            ("rpm", "0:1.0-10.el9", "0:1.0-2.el9", 1),
            ("pacman", "2:1.0-1", "1:9.0-1", 1),
            ("pacman", "1.0-1", "1.0-2", -1),
        ]
        for family, left, right, expected in cases:
            with self.subTest(family=family, left=left):
                self.assertEqual(compare_versions(family, left, right), expected)
                self.assertEqual(compare_versions(family, right, left), -expected)
                self.assertEqual(compare_versions(family, left, left), 0)

    def test_matching_backport_and_candidate(self):
        distro = detect_distribution("ID=debian\nVERSION_ID=12")
        pkg = Package("libssl3", "3.0.2-1+deb12u2+b1", "amd64", "openssl", "3.0.2-1+deb12u2")
        rule = Rule("CVE-2025-1234", "debian", "12", "openssl", "source",
                    "fixed", "3.0.2-1+deb12u3", scope_verified=True)
        compare = partial(compare_versions, "deb")
        self.assertEqual(evaluate(distro, pkg, rule, compare).status, Status.UNKNOWN)
        finding = evaluate(distro, pkg, rule, compare, origin_verified=True,
            candidate_version="3.0.2-1+deb12u3", candidate_scope_verified=True, repository_checked=True)
        self.assertEqual(finding.status, Status.VULNERABLE)
        self.assertEqual(finding.repository_fix, FixAvailability.AVAILABLE)
        self.assertEqual(evaluate(distro, replace(pkg, source_version=rule.fixed_version),
                                  rule, compare, origin_verified=True).status, Status.PATCHED)
        kali = detect_distribution("ID=kali\nVERSION_ID=2026.1")
        self.assertEqual(evaluate(kali, pkg, rule, compare, origin_verified=True).status, Status.UNKNOWN)
        self.assertEqual(evaluate(distro, pkg, replace(rule, state="not_affected"), compare,
                                  origin_verified=True).status, Status.NOT_AFFECTED)

    def test_vendor_adapters(self):
        raw = {"openssl": {"CVE-2025-1234": {"releases": {"bookworm": {"status":"resolved","fixed_version":"1.0-2"},
              "stretch":{"status":"resolved","fixed_version":"0"}, "sid":{"status":"undetermined"}}}}}
        rules = [item.rule for item in debian_rules(raw)]
        self.assertEqual([(r.release, r.state) for r in rules], [("12","fixed"), ("9","not_affected"), ("sid","unknown")])
        arch = [{"name":"AVG-test","status":"Unknown","packages":["openssl"],"issues":["CVE-2025-1234"],
                 "affected":"1.0-1","fixed":"1.0-2"}]
        self.assertEqual(next(arch_rules(arch)).rule.state, "unknown")
        arch[0]["status"] = "Fixed"
        rule = next(arch_rules(arch)).rule
        self.assertEqual(rule.fixed_version, "1.0-2")
        distro = detect_distribution("ID=arch")
        self.assertEqual(evaluate(distro, Package("openssl", "0.9-1"), rule,
                                  partial(compare_versions, "pacman"), origin_verified=True).status, Status.UNKNOWN)
