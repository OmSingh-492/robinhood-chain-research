"""Adapter state capture must not mistake matching getters for known swap math."""
import unittest

from robinhood_snapshot import capture as fetch


POOL, FACTORY, TOKEN0, TOKEN1, VIEW = ['0x' + f'{i:040x}' for i in range(1, 6)]


def words(*values):
    return '0x' + ''.join(f'{int(v, 16) if isinstance(v, str) else v % (1 << 256):064x}' for v in values)


class PairContext:
    def __init__(self, member=POOL):
        self.member = member

    def call(self, address, signature, args=()):
        value = self.try_call(address, signature, args)
        if value is None:
            raise fetch.RPCError('eth_call', 3, 'execution reverted')
        return value

    def calls(self, jobs):
        return [self.call(*job) for job in jobs]

    def try_call(self, address, signature, args=()):
        if address == POOL:
            return {'token0()': words(TOKEN0), 'token1()': words(TOKEN1),
                    'factory()': words(FACTORY), 'getReserves()': words(100, 200, 0),
                    'stable()': words(1)}.get(signature)
        if address == FACTORY:
            if signature == 'getPool(address,address,bool)':
                return words(self.member)
            if signature == 'getFee(address,bool)':
                assert args == (POOL, True)
                return words(17)
        if address in (TOKEN0, TOKEN1) and signature == 'balanceOf(address)':
            return words(100 if address == TOKEN0 else 200)
        return None

    def codehash(self, address):
        return '0x' + '00' * 32


class CLContext:
    block_hash = '0x' + '12' * 32

    def __init__(self, bad_tick=False, bitmap_error=None):
        self.bad_tick, self.bitmap_error = bad_tick, bitmap_error
        self.scanned = []

    def call(self, address, signature, args=()):
        if signature in ('tickBitmap(int16)', 'getTickBitmap(bytes32,int16)'):
            if self.bitmap_error:
                raise self.bitmap_error
            position = args[-1]
            self.scanned.append(position)
            return words({-1: 1 << 255, 0: 2}.get(position, 0))
        if signature in ('ticks(int24)', 'getTickInfo(bytes32,int24)'):
            net = 10 if args[-1] == -60 else (-9 if self.bad_tick else -10)
            return words(10, net, 0, 0) if signature.startswith('getTickInfo') else words(10, net, 0, 0, 0, 0, 0, 1)
        if signature == 'balanceOf(address)':
            return words(100)
        return {
            'slot0()': words(1 << 96, 0, 0, 1, 1, 0, 1),
            'liquidity()': words(10), 'fee()': words(3000), 'tickSpacing()': words(60),
            'token0()': words(TOKEN0), 'token1()': words(TOKEN1), 'factory()': words(FACTORY),
            'feeGrowthGlobal0X128()': words(0), 'feeGrowthGlobal1X128()': words(0),
            'poolManager()': words(POOL), 'getSlot0(bytes32)': words(1 << 96, 0, 0, 3000),
            'getLiquidity(bytes32)': words(10), 'getFeeGrowthGlobals(bytes32)': words(0, 0),
        }[signature]

    def calls(self, jobs):
        return [self.call(*job) for job in jobs]


def v3_pool():
    return dict(address=POOL, factory=FACTORY, family='v3', tokens=[TOKEN0, TOKEN1],
                parameters=dict(tick_spacing=60, configured_fee=3000))


class AdapterTests(unittest.TestCase):
    def test_unknown_pair_recovers_tokens_and_factory_fee_without_inventing_units(self):
        pool = dict(address=POOL, factory=FACTORY, family='solidly', tokens=[], parameters={})
        result = fetch.capture_v2(PairContext(), pool)
        self.assertEqual(pool['tokens'], [TOKEN0, TOKEN1])
        self.assertTrue(pool['discovery']['pool_identity_validated'])
        self.assertEqual(result['state']['raw_calls']['factory.getFee(address,bool)'], words(17))
        self.assertIsNone(result['state']['fee'])
        self.assertFalse(result['coverage']['complete'])

    def test_unknown_pair_rejects_mismatched_registry(self):
        with self.assertRaisesRegex(fetch.CaptureError, 'candidate registries'):
            fetch.capture_v2(PairContext(member=TOKEN0),
                             dict(address=POOL, factory=FACTORY, family='solidly', tokens=[]))

    def test_unknown_v3_captures_full_domain_without_certifying_pricing(self):
        ctx = CLContext()
        result = fetch.capture_v3(ctx, v3_pool())
        self.assertEqual(ctx.scanned, list(range(-58, 58)))
        self.assertEqual([t['tick'] for t in result['state']['ticks']], [-60, 60])
        self.assertTrue(result['state']['ticks_complete'])
        self.assertTrue(result['coverage']['ticks_complete'])
        self.assertFalse(result['coverage']['complete'])
        self.assertEqual(result['coverage']['unresolved'], ['unverified_v3_or_slipstream_pricing_implementation'])

    def test_unknown_v3_preserves_core_state_when_tick_validation_fails(self):
        result = fetch.capture_v3(CLContext(bad_tick=True), v3_pool())
        self.assertEqual(result['state']['liquidity'], 10)
        self.assertFalse(result['state']['ticks_complete'])
        self.assertTrue(any('net does not sum to zero' in x for x in result['coverage']['unresolved']))

    def test_unknown_v3_preserves_core_state_when_bitmap_getter_reverts(self):
        result = fetch.capture_v3(CLContext(bitmap_error=fetch.RPCError('eth_call', 3, 'execution reverted')), v3_pool())
        self.assertEqual(result['state']['liquidity'], 10)
        self.assertIsNone(result['state']['ticks'])
        self.assertFalse(result['coverage']['ticks_complete'])

    def test_unknown_v3_never_swallows_provider_failure(self):
        error = fetch.RPCError('eth_call', -32000, 'historical state unavailable')
        with self.assertRaises(fetch.RPCError):
            fetch.capture_v3(CLContext(bitmap_error=error), v3_pool())

    def test_custom_v4_view_does_not_certify_unknown_manager_math(self):
        pool = v3_pool()
        pool['family'] = 'v4'
        pool['parameters']['state_view'] = VIEW
        key = fetch.abi_encode(['address', 'address', 'uint24', 'int24', 'address'],
                               [TOKEN0, TOKEN1, 3000, 60, fetch.CL_ZERO_ADDRESS])
        pool['pool_key'] = '0x' + fetch.keccak256(key).hex()
        result = fetch.capture_v4(CLContext(), pool)
        self.assertTrue(result['state']['ticks_complete'])
        self.assertFalse(result['coverage']['complete'])
        self.assertIn('unverified_v4_manager_and_state_view_pricing_implementation', result['coverage']['unresolved'])


if __name__ == '__main__':
    unittest.main()
