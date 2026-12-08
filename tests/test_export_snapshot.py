"""Selection and capability checks across final JSONL publication."""
import json
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from robinhood_snapshot import capture as fetch


def pool(number, tokens, family='v2'):
    address = '0x' + f'{number:040x}'
    return fetch.compact_creation(dict(family=family, address=address, pool_key=address,
        factory=None, tokens=tokens, parameters={}, creation=None))


class ExportTests(unittest.TestCase):
    def export_fixture(self, candidates, *, merge_native=False, reporting=None):
        registry = {p['pool_id']: p for p in candidates}
        def capture(ctx, item):
            item.update(state={'reserves': [0, 0], 'balances': [0, 0], 'phase': 2},
                        coverage={'complete': True, 'unresolved': []})
            return item

        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(out=directory, workers=1, no_prune=False,
                no_wrap=True, keep_pruned=False, strict=False, merge_native=merge_native)
            ctx = SimpleNamespace(block_number=fetch.DEFAULT_BLOCK,
                block_hash=fetch.DEFAULT_BLOCK_HASH, block_timestamp=1,
                started_at=time.monotonic(), _call_cache={},
                rpc=SimpleNamespace(abort=threading.Event(), stats={}),
                history=SimpleNamespace(stats={}),
                raw=lambda *args: {'hash': fetch.DEFAULT_BLOCK_HASH})
            activity = fetch.ActivityIndex()
            activity.summary = {}
            with patch.object(fetch.supplemental, 'discover_curve', return_value=[]), patch.multiple(fetch,
                discover_registry=lambda ctx: registry,
                bulk_prepare_launch=lambda *args: None,
                synthetic_flap_pools=lambda *args: reporting or {},
                authenticate_cl_pools=lambda *args: None,
                build_tick_history=lambda *args: None,
                pool_state_checkpoint=lambda *args, **kw: set(),
                prefetch_pools=lambda *args: None,
                capture_one=capture,
                prefetch_tokens=lambda *args: None,
                capture_token=lambda ctx, token: {'record_type': 'token', 'id': f'{fetch.CHAIN_ID}:{token}',
                                                  'address': token, 'metadata_errors': []},
                build_activity_index=lambda *args: activity):
                self.assertEqual(fetch.export_snapshot(ctx, {}, [], args), 0)
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), ['pools.jsonl', 'tokens.jsonl'])
            return {kind: [json.loads(line) for line in Path(directory, kind + '.jsonl').read_text().splitlines()]
                    for kind in ('pools', 'tokens')}

    def test_zero_liquidity_and_closed_curves_survive_publication(self):
        a, b = fetch.NATIVE, fetch.WETH
        candidates = [pool(1, [a, b]), pool(2, [a, b], 'pons_curve'),
                      pool(3, [b, '0x' + 'ff' * 20]), pool(4, [a, b])]
        # The first two are parallel real venues; the last is an authenticated
        # reporting object, and the third is the only genuinely removable leaf.
        rows = self.export_fixture(candidates,
            reporting={candidates[3]['pool_id']: 'non_executable_flap_reporting_proxy'})['pools']
        exported = [row for row in rows if row['record_type'] == 'pool']
        self.assertEqual({row['id'] for row in exported}, {p['pool_id'] for p in candidates[:2]})
        self.assertEqual(rows[-1]['selected_pools'], 2)
        self.assertFalse(rows[-1]['exact_swap_simulation_complete'])
        self.assertEqual(rows[0]['pruning']['reason_counts'], {
            'leaf_pool_in_discovered_token_multigraph': 1,
            'non_executable_flap_reporting_proxy': 1})
        self.assertTrue(rows[0]['pruning']['initial_pruning_safe_after_token_resolution'])
        self.assertTrue(rows[0]['pruning']['final_topology_pruning_safe'])
        self.assertTrue(all(row['state']['reserves'] == ['0', '0'] for row in exported))
        self.assertTrue(all(row['quote']['pool_state_supported'] for row in exported))
        self.assertTrue(all(not row['quote']['supported'] for row in exported))

    def test_native_graph_alias_has_metadata_without_wrapper(self):
        token = '0x' + 'aa' * 20
        result = self.export_fixture([pool(1, [fetch.WETH, token]), pool(2, [token, fetch.WETH])],
                                     merge_native=True)
        token_ids = {row['id'] for row in result['tokens'] if row['record_type'] == 'token'}
        exported = [row for row in result['pools'] if row['record_type'] == 'pool']
        self.assertEqual(token_ids, {f'{fetch.CHAIN_ID}:{t}' for t in (fetch.NATIVE, fetch.WETH, token)})
        self.assertTrue(all(set(row['graph_tokens']) <= token_ids for row in exported))
        self.assertTrue(all(f'{fetch.CHAIN_ID}:{fetch.NATIVE}' not in row['tokens'] for row in exported))

    def test_pruning_header_matches_unresolved_connectivity(self):
        candidates = [pool(1, [fetch.WETH, '0x' + 'aa' * 20]),
                      pool(2, [fetch.WETH, '0x' + 'bb' * 20])]
        candidates[0]['discovery_error'] = 'conflicting identities'
        candidates[1]['parameters']['quote_token_pending_pinned_getter'] = True
        rows = self.export_fixture(candidates)['pools']
        self.assertEqual(rows[-1]['selected_pools'], 2)
        self.assertFalse(rows[0]['pruning']['initial_pruning_safe_after_token_resolution'])
        self.assertFalse(rows[0]['pruning']['final_topology_pruning_safe'])
        self.assertEqual(rows[0]['pruning']['reason_counts'], {})

    def test_graph_alias_does_not_change_pricing_token_order(self):
        item = pool(1, [fetch.WETH, '0x' + 'aa' * 20])
        item.update(state={'reserves': [7, 13]}, coverage={'complete': True})
        ctx = SimpleNamespace(block_number=1, block_hash='0x01', merge_native=True)
        row = fetch.pool_record(item, ctx, {}, {'keep': True})
        self.assertEqual(row['tokens'][0], f'{fetch.CHAIN_ID}:{fetch.WETH}')
        self.assertEqual(row['graph_tokens'][0], f'{fetch.CHAIN_ID}:{fetch.NATIVE}')
        self.assertEqual(row['state']['reserves'], ['7', '13'])
        self.assertTrue(row['quote']['pool_state_supported'])
        self.assertFalse(row['quote']['supported'])
        self.assertIn('transaction_context_and_token_behavior_not_verified', row['quote']['missing'])

    def test_supplemental_dispatch_preserves_partial_metric_state(self):
        item = pool(1, [fetch.WETH, '0x' + 'aa' * 20], 'metric')
        def calls(jobs, allow_failure=False):
            self.assertTrue(allow_failure)
            self.assertEqual(jobs, [(token, 'balanceOf(address)', (item['address'],)) for token in item['tokens']])
            return ['0x' + fetch._word(value).hex() for value in (100, 200)]
        ctx = SimpleNamespace(calls=calls, block_number=1, block_hash='0x01',
                              rpc=SimpleNamespace(abort=threading.Event(), redact=str))
        captured = fetch.capture_one(ctx, item)
        self.assertEqual(captured['state']['balances'], [100, 200])
        self.assertFalse(captured['coverage']['complete'])
        self.assertIn('metric_current_oracle_bins_extensions_and_fees_not_captured',
                      captured['coverage']['unresolved'])
        row = fetch.pool_record(captured, ctx, {}, {'keep': True})
        self.assertEqual(row['state']['balances'], ['100', '200'])
        self.assertFalse(row['quote']['pool_state_supported'])
        self.assertFalse(row['quote']['supported'])


if __name__ == '__main__':
    unittest.main()
