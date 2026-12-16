"""Offline regression tests for the native Linux packaging gate."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from linux_abi import check_binary, required_glibc


def report(*names):
    return "Version needs section '.gnu.version_r' contains 1 entry:\n" + "".join(
        f"  0x0010:   Name: {name}  Flags: none  Version: 2\n" for name in names
    )


class LinuxAbi(unittest.TestCase):
    def test_numeric_maximum(self):
        self.assertEqual(required_glibc(report("GLIBC_2.9", "GLIBC_2.34", "GLIBC_2.2.5", "GCC_3.0")), "2.34")
        self.assertEqual(required_glibc(report("GLIBC_2.17")), "2.17")

    def test_forbidden_imports(self):
        for name in ("GLIBC_2.34.1", "GLIBC_2.35", "GLIBC_2.39", "GLIBC_3.0",
                     "GLIBC_PRIVATE", "GLIBC_ABI_DT_RELR", "GLIBC_2.a"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                required_glibc(report("GLIBC_2.34", name))

    def test_missing_imports(self):
        for text in ("", "Name: GLIBC_2.17", report("GCC_3.0")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                required_glibc(text)

    @patch("linux_abi.subprocess.check_output")
    def test_architecture_and_loader(self, readelf):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "pinghubd"
            for arch, machine, loader in (("x86_64", 62, "/lib64/ld-linux-x86-64.so.2"),
                                           ("aarch64", 183, "/lib/ld-linux-aarch64.so.1")):
                path.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little"))
                readelf.return_value = f"[Requesting program interpreter: {loader}]\n" + report("GLIBC_2.34")
                self.assertEqual(check_binary(path, arch), "2.34")
                with self.assertRaises(ValueError):
                    check_binary(path, "aarch64" if arch == "x86_64" else "x86_64")
                readelf.return_value = report("GLIBC_2.34")
                with self.assertRaises(ValueError):
                    check_binary(path, arch)
            path.write_bytes(b"not an ELF")
            with self.assertRaises(ValueError):
                check_binary(path, "aarch64")


if __name__ == "__main__":
    unittest.main()
