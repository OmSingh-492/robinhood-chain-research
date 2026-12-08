"""Token metadata must never certify untested transfer behavior."""

import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from robinhood_snapshot import capture as fetch


TOKEN = '0x' + '11' * 20
IMPLEMENTATION = '0xb35490d6f9163de4f80d88dc75c3516eb64c5ae2'


def word(value):
    return '0x' + f'{value:064x}'


class Context:
    block_number, block_hash = 123, '0x' + 'ab' * 32
    block_ref = {'blockHash': block_hash, 'requireCanonical': True}

    def __init__(self, stock=False):
        self.rpc = SimpleNamespace(abort=threading.Event(), redact=str)
        self.hashes = {TOKEN: fetch._STOCK_PROXY_HASH if stock else '0x' + '12' * 32,
                       fetch._STOCK_REGISTRY: fetch._STOCK_REGISTRY_HASH,
                       IMPLEMENTATION: fetch._STOCK_IMPLEMENTATION_HASH}
        self.values = {'implementation()': int(IMPLEMENTATION, 16),
                       'paused()': 1, 'tokenPaused()': 0, 'oraclePaused()': 1,
                       'uiMultiplier()': 1000775000000000000,
                       'newUIMultiplier()': 1000800000000000000,
                       'effectiveAt()': 1800000000}
        self.calls = []

    def codehash(self, address):
        return self.hashes[address]

    def call(self, address, signature):
        self.calls.append((address, signature))
        value = self.values[signature]
        if isinstance(value, Exception):
            raise value
        return word(value)

    def try_call(self, address, signature):
        return {'name()': '0x' + b'Example'.ljust(32, b'\0').hex(),
                'symbol()': '0x' + b'EX'.ljust(32, b'\0').hex(),
                'decimals()': word(18), 'totalSupply()': word(1000)}[signature]


class TokenStateTests(unittest.TestCase):
    def test_metadata_and_code_hash_do_not_certify_transfers(self):
        ctx = Context()
        row = fetch.capture_token(ctx, TOKEN)
        self.assertEqual(row['symbol'], 'EX')
        self.assertEqual(row['runtime_code_hash'], ctx.hashes[TOKEN])
        self.assertEqual(row['transfer_model'], 'unknown')
        self.assertFalse(row['transfer_model_verified'])
        self.assertEqual(row['transfer_fees'], dict.fromkeys(('buy', 'sell', 'transfer')))
        self.assertIsNone(row['transfer_restrictions'])
        self.assertIsNone(row['stock_state'])
        self.assertEqual(ctx.calls, [])  # No arbitrary pause/tax/transfer probes.

    def test_stock_ui_multiplier_is_not_a_raw_balance_rebase(self):
        row = fetch.capture_token(Context(stock=True), TOKEN)
        state = row['stock_state']
        self.assertTrue(state['runtime_verified'])
        self.assertEqual(state['ui_multiplier'], '1000775000000000000')
        self.assertEqual(state['new_ui_multiplier'], '1000800000000000000')
        self.assertEqual(state['effective_at'], '1800000000')
        self.assertFalse(state['affects_raw_balances'])
        self.assertTrue(row['transfer_restrictions']['paused'])
        self.assertIsNone(row['transfer_restrictions']['account_status'])
        self.assertFalse(row['transfer_model_verified'])
        self.assertEqual(row['behavior_errors'], [])

    def test_changed_beacon_or_implementation_is_not_profiled(self):
        for address in (fetch._STOCK_REGISTRY, IMPLEMENTATION):
            with self.subTest(address=address):
                ctx = Context(stock=True)
                ctx.hashes[address] = '0x' + 'ee' * 32
                row = fetch.capture_token(ctx, TOKEN)
                self.assertIsNone(row['stock_state'])
                self.assertTrue(row['behavior_errors'])
                self.assertFalse(any(sig == 'paused()' for _, sig in ctx.calls))

    def test_bad_optional_getter_retains_other_verified_observations(self):
        ctx = Context(stock=True)
        ctx.values['paused()'] = 2
        row = fetch.capture_token(ctx, TOKEN)
        self.assertIsNone(row['stock_state']['paused'])
        self.assertIsNone(row['transfer_restrictions']['paused'])
        self.assertEqual(row['stock_state']['effective_at'], '1800000000')
        self.assertTrue(row['behavior_errors'])

    def test_missing_historical_state_aborts_token_capture(self):
        ctx = Context(stock=True)
        ctx.rpc.abort.set()
        ctx.values['paused()'] = fetch.CaptureError('Historical state unavailable')
        with self.assertRaises(fetch.CaptureError):
            fetch.capture_token(ctx, TOKEN)

    def test_runtime_batch_is_pinned_and_reused(self):
        ctx = Context()
        requests = []
        ctx.rpc.batch = lambda jobs: requests.extend(jobs) or ['0x6000']
        with patch.object(fetch, '_prefetch_cache'):
            fetch.prefetch_tokens(ctx, [TOKEN, TOKEN, fetch.NATIVE])
        self.assertEqual(requests, [('eth_getCode', [TOKEN, ctx.block_ref])])
        row = fetch.capture_token(ctx, TOKEN)
        self.assertEqual(row['runtime_code_hash'], '0x' + fetch.keccak256(bytes.fromhex('6000')).hex())

    def test_native_does_not_probe_contract_code(self):
        row = fetch.capture_token(Context(), fetch.NATIVE)
        self.assertEqual(row['transfer_model'], 'native')
        self.assertTrue(row['transfer_model_verified'])


if __name__ == '__main__':
    unittest.main()
