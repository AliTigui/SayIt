import random
import unittest

import traffic_shaping_model as model


class TrafficModelTests(unittest.TestCase):
    def test_auc_ties_and_separation(self):
        self.assertEqual(model.auc([0, 1], [1, 1]), 0.5)
        self.assertEqual(model.auc([0, 1], [1, 2]), 1.0)
        self.assertEqual(model.auc([0, 1], [2, 1]), 0.0)

    def test_fixed_cover_is_independent_of_messages_in_ideal_model(self):
        empty = model.simulate([], 100, "maximum_fixed", random.Random(7))
        busy = model.simulate([(10, 300), (10, 700), (11, 500)], 100, "maximum_fixed", random.Random(7))
        self.assertEqual(empty[0], busy[0])
        self.assertEqual(empty[1], busy[1])
        self.assertEqual(busy[-1], 0)

    def test_random_cover_schedule_is_independent_of_messages_in_ideal_model(self):
        empty = model.simulate([], 100, "balanced_cover", random.Random(9))
        busy = model.simulate([(8, 700), (9, 700)], 100, "balanced_cover", random.Random(9))
        self.assertEqual(empty[0], busy[0])
        self.assertEqual(empty[1], busy[1])

    def test_batching_preserves_bytes_and_accounts_for_unfinished(self):
        result = model.simulate([(0, 700), (1, 700), (9, 300)], 10, "batched", random.Random(9))
        self.assertEqual(result[-1], 0)
        self.assertEqual(result[3], 3)
        self.assertEqual(sum(result[0]), 3 * (model.FRAME + model.OVERHEAD))

    def test_seed_reproducibility(self):
        self.assertEqual(model.one_trial(7, 20), model.one_trial(7, 20))


if __name__ == "__main__":
    unittest.main()
