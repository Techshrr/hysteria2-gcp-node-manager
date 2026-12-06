import unittest

from gcp_node.accounting import CycleLedger, DEFAULT_LIMIT_BYTES, GIB
from gcp_node import release


class CycleLedgerTests(unittest.TestCase):
    def test_candidate_does_not_reduce_protection(self):
        initial = CycleLedger()
        current = initial.observe(100, 90).observe(40, 0)
        self.assertEqual((current.raw_tx, current.candidate_tx), (140, 90))
        self.assertEqual(current.protective_tx, 140)
        self.assertEqual(initial.raw_tx, 0)

    def test_limit_inclusive_and_binary_units(self):
        self.assertEqual(DEFAULT_LIMIT_BYTES, 195 * 1024 ** 3)
        self.assertFalse(CycleLedger(195 * GIB - 1).should_trip())
        self.assertTrue(CycleLedger(195 * GIB, 195 * GIB).should_trip())
        self.assertTrue(CycleLedger(195 * GIB + 1).should_trip())

    def test_invalid_counts_rejected(self):
        for invalid in (-1, True, 1.0, '1', None):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    CycleLedger(raw_tx=invalid)
                with self.assertRaises(ValueError):
                    CycleLedger().observe(10, invalid)
                with self.assertRaises(ValueError):
                    CycleLedger().observe(invalid)
                with self.assertRaises(ValueError):
                    CycleLedger().should_trip(invalid)
        with self.assertRaises(ValueError):
            CycleLedger(1, 2)
        with self.assertRaises(ValueError):
            CycleLedger().observe(1, 2)
        with self.assertRaises(ValueError):
            CycleLedger(uncertain=1)
        with self.assertRaises(ValueError):
            CycleLedger().should_trip(0)

    def test_uncertainty_latches(self):
        ledger = CycleLedger().observe(1).mark_uncertain()
        self.assertTrue(ledger.should_trip())
        self.assertTrue(ledger.observe(100).should_trip())
        self.assertEqual(ledger.observe(100).raw_tx, 101)
        self.assertFalse(CycleLedger().should_trip())

    def test_large_counts_exact(self):
        value = 2 ** 60 + 1
        ledger = CycleLedger().observe(value, value - 1).observe(1, 1)
        self.assertEqual(ledger.raw_tx, value + 1)
        self.assertEqual(ledger.candidate_tx, value)

    def test_release_identity_separate_from_dependencies(self):
        self.assertNotEqual(release.PRODUCT_REPOSITORY, release.UPSTREAM_REPOSITORY)
        self.assertNotEqual(release.PRODUCT_REPOSITORY, release.AWG_ARTIFACT_REPOSITORY)
        self.assertNotEqual(release.PRODUCT_REPOSITORY, release.HYSTERIA_CORE_REPOSITORY)
        self.assertEqual(len(release.UPSTREAM_COMMIT), 40)


if __name__ == '__main__':
    unittest.main()
