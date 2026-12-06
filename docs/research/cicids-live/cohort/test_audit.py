import copy
import unittest
from audit import audit


def row(day='Tuesday', label=0, feature=1, offsets=(1, 2)):
    return dict(day=day, malicious=label, family='BENIGN' if not label else 'SSH-Patator',
                features=[feature] * 9, packet_offsets=list(offsets))


class AdmissionAuditTests(unittest.TestCase):
    def test_empty_and_single_class_not_ready(self):
        self.assertFalse(audit([])['training_ready'])
        self.assertFalse(audit([row()])['class_support_pass'])

    def test_conflicting_vectors_not_relabelled(self):
        result = audit([row(), row(label=1, offsets=(3, 4))])
        self.assertEqual(result['conflicting_vector_groups'], 1)
        self.assertEqual(result['total_rows'], 2)

    def test_cross_day_equal_vectors_flagged(self):
        self.assertEqual(audit([row(), row('Wednesday')])['cross_partition_equal_vectors'], 1)

    def test_repeated_source_packets_flagged(self):
        self.assertEqual(audit([row(), row(feature=2)])['repeated_packet_observations'], 1)

    def test_invalid_features_rejected(self):
        for value in (float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                audit([row(feature=value)])

    def test_identity_and_label_errors_fail(self):
        bad = row('Unknown')
        with self.assertRaises(ValueError):
            audit([bad])
        bad = copy.deepcopy(row())
        bad['family'] = 'SSH-Patator'
        with self.assertRaises(ValueError):
            audit([bad])


if __name__ == '__main__':
    unittest.main()
