"""Contract checks for the separately grouped known-family development study."""
import unittest

import numpy as np

from .v2_prepare import group, split
from .v2_baseline import sampled_indices


class GroupContract(unittest.TestCase):
    def test_reverse_direction_and_tuple_reuse_stay_together(self):
        a = {"Source IP": "192.0.2.1", "Source Port": "12345",
             "Destination IP": "198.51.100.2", "Destination Port": "443"}
        b = {"Source IP": a["Destination IP"], "Source Port": a["Destination Port"],
             "Destination IP": a["Source IP"], "Destination Port": a["Source Port"]}
        self.assertEqual(group("Tuesday", a), group("Tuesday", b))
        self.assertEqual(split(group("Tuesday", a)), split(group("Tuesday", b)))
        self.assertNotEqual(group("Tuesday", a), group("Wednesday", a))

    def test_bad_endpoint_is_rejected(self):
        with self.assertRaises(ValueError):
            group("Tuesday", {"Source IP": "bad", "Source Port": "1",
                              "Destination IP": "192.0.2.2", "Destination Port": "2"})

    def test_training_sample_takes_complete_groups_and_is_stable(self):
        g = np.asarray([b"a", b"a", b"b", b"b", b"c", b"d", b"d", b"e"], dtype="S16")
        y = np.asarray([0, 0, 0, 0, 1, 1, 1, 1], dtype=np.uint8)
        family = np.asarray([0, 0, 0, 0, 1, 1, 1, 2], dtype=np.uint8)
        first = sampled_indices(y, family, g)
        np.testing.assert_array_equal(first, sampled_indices(y, family, g))
        chosen = set(first.tolist())
        for key in np.unique(g):
            members = set(np.flatnonzero(g == key).tolist())
            self.assertIn(members & chosen, (set(), members))


if __name__ == "__main__":
    unittest.main()
