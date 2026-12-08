import unittest
from types import SimpleNamespace

from robinhood_snapshot import discovery as d


def abi(*words):
    return '0x' + ''.join(format(v, '064x') for v in words)


def event(signature, indexed, words):
    return dict(address=d.ZERO[:-1] + '9', topics=[d.EXTRA_TOPICS[signature]] + [abi(v) for v in indexed],
                data=abi(*words))


class DiscoveryTests(unittest.TestCase):
    def test_indexed_pair_variants_preserve_identity(self):
        for signature, fields in ((d.PAIR, [1, 2, 3, 4]), (d.SOLIDLY, [1, 2, 1, 3, 4])):
            pools = [d.decode_extra(event(signature, fields[:n], fields[n:])) for n in (2, 3)]
            self.assertEqual(pools[0]['tokens'], pools[1]['tokens'])
            self.assertEqual(pools[0]['address'], d.ZERO[:-1] + '3')
            self.assertEqual(pools[0]['parameters'], pools[1]['parameters'])
            self.assertFalse(pools[0]['discovery']['implementation_validated'])
        with self.assertRaises(ValueError):
            d.decode_extra(event(d.SOLIDLY, [1, 2, 2], [3, 4]))

    def test_infinity_keeps_manager_and_pool_key_distinct(self):
        p = d.decode_extra(event(d.INFINITY, [12, 0, 2], [3, 500, 10, 2**96, 2**256-1]))
        self.assertEqual(p['address'], d.ZERO[:-1] + '9')
        self.assertEqual(p['pool_key'], abi(12))
        self.assertEqual(p['tokens'][0], d.ZERO)
        self.assertEqual(p['parameters']['initial_tick'], -1)
        with self.assertRaises(ValueError):
            d.decode_extra(event(d.INFINITY, [12, 0, 2], [3, 500, 10, 2**96, 2**24-1]))

    def test_metric_dynamic_creation(self):
        head = [0, 9, 3, 4, 23*32] + [0]*6 + [0]*4 + [100, 200, 300, 400] + [5, 0, 25*32, 27*32]
        self.assertEqual(len(head), 23)
        p = d.decode_extra(event(d.METRIC, [3, 1, 2], head + [1, 7, 1, 8, 0]))
        self.assertEqual(p['parameters']['extensions'], [d.ZERO[:-1] + '7'])
        self.assertEqual(p['parameters']['initial_nonnegative_bins'], [8])
        for bad in (head + [1, 7, 1, 8], head + [1, 7, 1, 8, 0, 0]):
            with self.assertRaises(ValueError):
                d.decode_extra(event(d.METRIC, [3, 1, 2], bad))
        head[4] = 0
        with self.assertRaises(ValueError):
            d.decode_extra(event(d.METRIC, [3, 1, 2], head + [1, 7, 1, 8, 0]))

    def test_balancer_keeps_all_pool_tokens_and_rate_providers(self):
        head = [21*32, 10**15, 12] + [0]*18
        config = [1, 0, 0, 0, 2, 1, 7, 1, 3, 0, 0, 0]
        p = d.decode_extra(event(d.BALANCER, [8, 7], head + [3] + config))
        self.assertEqual(len(p['tokens']), 3)
        self.assertEqual(p['parameters']['token_config'][1]['rate_provider'], d.ZERO[:-1] + '7')
        self.assertTrue(p['parameters']['token_config'][1]['pays_yield_fees'])
        config[-1] = 2
        with self.assertRaises(ValueError):
            d.decode_extra(event(d.BALANCER, [8, 7], head + [3] + config))

    def test_curve_registry_retains_empty_and_unresolved_pools(self):
        class Context:
            block_hash = '0x' + 'ab'*32
            def code(self, address):
                return '0x01' if address == d.CURVE_FACTORIES[0][0] else '0x'
            def call(self, address, signature):
                self_test.assertEqual(signature, 'pool_count()')
                return abi(2)
            def calls(self, jobs, allow_failure=False):
                if jobs[0][1] == 'pool_list(uint256)':
                    return [abi(100), abi(101)]
                self_test.assertTrue(allow_failure)
                return [abi(32, 3, 1, 2, int(d.CURVE_NATIVE, 16)), None]
        self_test = self
        pools = list(d.discover_curve(Context()))
        self.assertEqual(len(pools), 2)
        self.assertEqual(len(pools[0]['tokens']), 3)
        self.assertEqual(pools[0]['tokens'][-1], d.ZERO)
        self.assertEqual(pools[0]['parameters']['registry_coins'][-1], d.CURVE_NATIVE)
        self.assertEqual(pools[1]['tokens'], [])
        self.assertIn('discovery_error', pools[1])
        self.assertEqual(pools[0]['discovery']['evidence_block_hash'], Context.block_hash)

    def test_curve_registry_failure_does_not_silently_skip_factory(self):
        context = SimpleNamespace(code=lambda _: '0x01', call=lambda *args: '0x', block_hash='0xab')
        with self.assertRaises(ValueError):
            list(d.discover_curve(context))

    def test_partial_state_keeps_current_getters_without_claiming_quotes(self):
        pool = d.decode_extra(event(d.INFINITY, [12, 0, 2], [3, 500, 10, 2**96, 0]))
        ctx = SimpleNamespace(calls=lambda jobs, allow_failure: [abi(2**96, 2**256-1, 100, 500), abi(900)])
        result = d.capture_state(ctx, pool)
        self.assertEqual(result['state']['liquidity'], 900)
        self.assertEqual(result['state']['tick'], -1)
        self.assertFalse(result['coverage']['complete'])
        self.assertIn('initialized_ticks_not_enumerated', result['coverage']['unresolved'])
        ctx.calls = lambda jobs, allow_failure: [None, abi(900)]
        result = d.capture_state(ctx, pool)
        self.assertIsNone(result['state']['raw_getters'][0]['result'])
        self.assertFalse(result['coverage']['complete'])

    def test_balancer_state_rejects_changed_token_order(self):
        pool = d.decode_extra(event(d.BALANCER, [8, 7], [21*32, 1, 12] + [0]*18 + [2, 1, 0, 0, 0, 2, 0, 0, 0]))
        # The vault's live token order differs from the registration event.
        info = abi(128, 224, 448, 544, 2, 2, 1, 2, 0, 0, 0, 0, 0, 0, 2, 100, 200, 2, 100, 200)
        ctx = SimpleNamespace(calls=lambda jobs, allow_failure: [info, None, abi(*([0]*13)), None])
        result = d.capture_state(ctx, pool)
        self.assertTrue(any('token order' in x for x in result['coverage']['unresolved']))
        self.assertNotIn('reserves', result['state'])


if __name__ == '__main__':
    unittest.main()
