"""3.96.2: the reason of a failed apt / dnf run - only its own error lines, short - goes with the host's error to Central / MCP.

Run from backend/:  python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Reason(unittest.TestCase):
    def test_apt_lines(self):
        from services import linux_manage as m
        out = ("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
               "Err:5 https://repo.example/apt jammy InRelease\n"
               "  The following signatures were invalid: EXPKEYSIG 1234\n"
               "W: GPG error: https://repo.example/apt jammy InRelease: invalid\n"
               "E: The repository 'https://repo.example/apt jammy InRelease' is not signed.\n")
        r = m._reason(out)
        self.assertTrue(r.startswith(" - Err:5 https://repo.example/apt"))
        self.assertIn("W: GPG error", r)
        self.assertNotIn("Hit:1", r)
        self.assertNotIn("E: The repository", r)          # two lines at most

    def test_dnf_and_nothing(self):
        from services import linux_manage as m
        self.assertEqual(m._reason("Error: Failed to download metadata for repo 'ol9_appstream'"),
                         " - Error: Failed to download metadata for repo 'ol9_appstream'")
        self.assertEqual(m._reason("Reading package lists..."), "")
        self.assertEqual(m._reason(None), "")
        self.assertLessEqual(len(m._reason("E: " + "x" * 1000)), 303)


if __name__ == "__main__":
    unittest.main()
