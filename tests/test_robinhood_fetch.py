"""Offline regressions for graph selection; run python -m unittest."""

import random
import unittest

from robinhood_snapshot.capture import NATIVE, WETH, benchmark_tokens, cycle_selection, topology_resolved


def pool(ident, *tokens, **extra):
    return {'pool_id': ident, 'tokens': list(tokens), **extra}


class CycleSelectionTests(unittest.TestCase):
    def assert_selection(self, pools, expected, merge_native=False):
        keep, reasons = cycle_selection(pools, merge_native)
        self.assertEqual(keep, set(expected))
        self.assertEqual(set(reasons), {p['pool_id'] for p in pools} - keep)
        self.assertTrue(all(reason == 'leaf_pool_in_discovered_token_multigraph'
                            for reason in reasons.values()))

    def test_single_pool_and_long_chain_are_peeled_iteratively(self):
        self.assert_selection([pool('ab', 'a', 'b')], [])
        self.assert_selection([pool(str(i), str(i), str(i + 1)) for i in range(10_000)], [])

    def test_parallel_pools_survive_even_with_zero_liquidity(self):
        self.assert_selection([pool('ab1', 'a', 'b', state={'liquidity': 0}),
                               pool('ab2', 'b', 'a', state={'liquidity': 0})], ['ab1', 'ab2'])

    def test_triangle_keeps_edges_and_peels_dangling_chain(self):
        pools = [pool('ab', 'a', 'b'), pool('bc', 'b', 'c'), pool('ca', 'c', 'a'),
                 pool('cd', 'c', 'd'), pool('de', 'd', 'e')]
        self.assert_selection(pools, ['ab', 'bc', 'ca'])

    def test_bridge_between_cycles_is_preserved(self):
        pools = [pool('ab', 'a', 'b'), pool('bc', 'b', 'c'), pool('ca', 'c', 'a'),
                 pool('cd', 'c', 'd'), pool('de', 'd', 'e'), pool('ef', 'e', 'f'),
                 pool('fg', 'f', 'g'), pool('ge', 'g', 'e')]
        self.assert_selection(pools, [p['pool_id'] for p in pools])

    def test_unresolved_identity_prevents_unprovable_pruning(self):
        for tokens in (None, [], ['a'], ['a', 'a'], ['a', None], ['a', {}]):
            with self.subTest(tokens=tokens):
                self.assertFalse(topology_resolved({'tokens': tokens}))
                self.assert_selection([pool('known', 'a', 'b'),
                                       {'pool_id': 'unknown', 'tokens': tokens}], ['known', 'unknown'])
        self.assert_selection([pool('known', 'a', 'b'),
                               pool('conflict', 'c', 'd', discovery_error='conflicting tokens')],
                              ['known', 'conflict'])
        self.assert_selection([pool('known', 'a', 'b'), pool('pending', 'c', 'd',
                               parameters={'quote_token_pending_pinned_getter': True})],
                              ['known', 'pending'])

    def test_topology_resolution_includes_conflicts_and_pending_getters(self):
        self.assertTrue(topology_resolved(pool('known', 'a', 'b')))
        self.assertTrue(topology_resolved(pool('wrap', NATIVE, WETH)))
        self.assertFalse(topology_resolved(pool('conflict', 'a', 'b', discovery_error='conflict')))
        self.assertFalse(topology_resolved(pool('pending', 'a', 'b',
                         parameters={'quote_token_pending_pinned_getter': True})))

    def test_multiasset_pool_is_one_conservatively_retained_venue(self):
        pools = [pool('multi', 'a', 'b', 'c'), pool('ab', 'a', 'b'),
                 pool('cd', 'c', 'd'), pool('de', 'd', 'e')]
        self.assert_selection(pools, ['multi', 'ab'])
        self.assert_selection([pool('isolated', 'a', 'b', 'c')], ['isolated'])

    def test_native_and_wrapped_assets_remain_distinct(self):
        pools = [pool('native', NATIVE, 'x'), pool('wrapped', WETH, 'x')]
        self.assert_selection(pools, [])
        self.assert_selection(pools + [pool('wrap', NATIVE, WETH)], ['native', 'wrapped', 'wrap'])

    def test_alias_projection_does_not_mutate_settlement_assets(self):
        native, wrapped = pool('native', NATIVE, 'x'), pool('wrapped', WETH, 'x')
        self.assertEqual(benchmark_tokens(wrapped), [WETH, 'x'])
        self.assertEqual(benchmark_tokens(wrapped, True), [NATIVE, 'x'])
        self.assert_selection([native, wrapped], ['native', 'wrapped'], merge_native=True)
        self.assertEqual(wrapped['tokens'], [WETH, 'x'])

    def test_projected_conversion_self_edges_do_not_mask_leaves(self):
        pools = [pool('wrap', NATIVE, WETH), pool('swap', WETH, NATIVE), pool('leaf', WETH, 'x')]
        self.assert_selection(pools, ['wrap', 'swap'], merge_native=True)

    def test_multiasset_aliases_remain_conservative(self):
        pools = [pool('multi', NATIVE, WETH, 'a'), pool('ab', 'a', 'b')]
        self.assert_selection(pools, ['multi'], merge_native=True)

    def test_matches_literal_repeated_leaf_rule(self):
        randomizer = random.Random(4663)
        for _ in range(100):
            pools = [pool(str(i), *randomizer.sample('abcdefgh', 2))
                     for i in range(randomizer.randrange(20))]
            remaining = {p['pool_id']: p['tokens'] for p in pools}
            while True:
                degree = {t: sum(t in pair for pair in remaining.values()) for t in 'abcdefgh'}
                leaves = {ident for ident, pair in remaining.items() if any(degree[t] == 1 for t in pair)}
                if not leaves:
                    break
                remaining = {ident: pair for ident, pair in remaining.items() if ident not in leaves}
            self.assert_selection(pools, remaining)


if __name__ == '__main__':
    unittest.main()
