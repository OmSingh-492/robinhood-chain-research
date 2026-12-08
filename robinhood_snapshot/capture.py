#!/usr/bin/env python3
"""Robinhood fixed-block exporter (Python 3.10+, pycryptodome, hypersync).

Set ENVIO_API_TOKEN and an archive RPC in .env. Run python -m robinhood_snapshot.capture.
Outputs only tokens.jsonl and pools.jsonl, with snapshot and summary records.
State uses EIP-1898 blockHash/requireCanonical; this is S_N plus block-N
activity, not a pre-state for replay. Normalized quantities are decimal strings;
raw RPC fields retain hex. Loading time is separate from cycle-search timing.
Discovery covers recognized event families. Custom hooks, taxes, rebases and
unknown implementations may lack quote state: inspect quote.pool_state_supported
and quote.pool_state_missing. quote.supported requires execution verification,
which this exporter does not perform. Every pool has a state/model/quote envelope; pricing
math still depends on model.id and the recorded assumptions.
--strict fails when a retained pool has unresolved adapter state.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import http.client
import inspect
import itertools
import json
import os
from pathlib import Path
import random
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from . import discovery as supplemental

CHAIN_ID = 4663
DEFAULT_BLOCK = 80_029_213
DEFAULT_BLOCK_HASH = '0x4a898f6ad95c35712cb317a249c683a5dd519385500afca9115cb79f85425fa4'
SCHEMA_VERSION = '3.0.0'
NATIVE = '0x0000000000000000000000000000000000000000'
WETH = '0x0bd7d308f8e1639fab988df18a8011f41eacad73'

from Crypto.Hash import keccak as _fast_keccak


def keccak256(data):
    return _fast_keccak.new(digest_bits=256, data=data).digest()


class CaptureError(RuntimeError):
    pass


class RPCError(CaptureError):
    def __init__(self, method, code, message):
        self.method, self.code, self.message = method, code, str(message)
        super().__init__(f'{method}: RPC {code}: {self.message}')

    @property
    def is_revert(self):
        text = self.message.lower()
        return self.code == 3 or any(x in text for x in ('execution reverted', 'vm execution error', 'invalid opcode', 'out of gas'))

    @property
    def is_limit(self):
        text = self.message.lower()
        if self.code == 429 or any(x in text for x in ('rate limit', 'too many requests', 'compute unit', 'throughput', 'quota')):
            return False
        if self.code in (408, 413, 504):
            return True
        return any(x in text for x in ('too many', 'block range', 'response size', 'query returned', 'result limit', 'log limit', 'exceed', 'timed out', 'timeout'))

    @property
    def is_state_unavailable(self):
        # A contract's own revert string must not be confused with a node's
        # historical-state/retention failure.
        if self.is_revert:
            return False
        text = self.message.lower()
        direct = ('missing trie node', 'historical state', 'archive access', 'archive node',
                  'archive data', 'old data not available', 'old data is not available',
                  'recent blocks', 'not canonical', 'header not found', 'unknown block hash')
        return (any(x in text for x in direct)
                or ('state' in text and any(x in text for x in ('pruned', 'unavailable', 'not available', 'not found', 'does not exist', 'is missing')))
                or ('archive' in text and any(x in text for x in ('required', 'enable', 'access', 'plan')))
                or ('header' in text and 'not found' in text)
                or ('retention' in text and ('block' in text or 'state' in text)))

    @property
    def is_access_rejected(self):
        if self.is_revert:
            return False
        text = self.message.lower()
        return self.code in (401, 402, 403) or any(x in text for x in (
            'invalid api key', 'api key is invalid', 'authentication required',
            'unauthorized', 'not authorized', 'access denied', 'payment required',
            'subscription required', 'upgrade your plan',
        ))

    @property
    def is_stale_layer(self):
        # Snapshot layers can become invalid while the chain advances (see
        # go-ethereum/core/state/snapshot/snapshot.go, ErrSnapshotStale).
        # This provider's wording does not identify its exact implementation.
        # Retry this exact upstream error, never a contract revert containing it.
        return self.code == -32000 and self.message.strip().lower() == 'layer stale'


def _split_types(text):
    if not text:
        return []
    pieces, start, depth = [], 0, 0
    for i, c in enumerate(text):
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif c == ',' and depth == 0:
            pieces.append(text[start:i])
            start = i+1
    if depth:
        raise ValueError('Unbalanced ABI type tuple')
    pieces.append(text[start:])
    return pieces


def _word(value):
    return (int(value) % (1 << 256)).to_bytes(32, 'big')


def _encode_static(typ, value):
    if typ.startswith('(') and typ.endswith(')'):
        return abi_encode(_split_types(typ[1:-1]), value)
    array = re.fullmatch(r'(.*)\[(\d+)\]', typ)
    if array:
        subtype, size = array.groups()
        if len(value) != int(size):
            raise ValueError('Wrong fixed-array length')
        return b''.join(_encode_static(subtype, x) for x in value)
    if typ == 'address':
        if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
            raise ValueError(f'Invalid ABI address: {value!r}')
        return bytes(12)+bytes.fromhex(value[2:])
    if typ == 'bool':
        if value not in (True, False, 0, 1):
            raise ValueError('Invalid ABI bool')
        return _word(value)
    sized_bytes = re.fullmatch(r'bytes(\d+)', typ)
    if sized_bytes:
        width = int(sized_bytes.group(1))
        if isinstance(value, int):
            value = value.to_bytes(width, 'big')
        elif isinstance(value, str):
            value = bytes.fromhex(value.removeprefix('0x'))
        if not 1 <= width <= 32 or len(value) != width:
            raise ValueError('Wrong fixed-bytes width')
        return bytes(value)+bytes(32-width)
    integer = re.fullmatch(r'(u?int)(\d*)', typ)
    if integer:
        signed = integer.group(1) == 'int'
        bits = int(integer.group(2) or '256')
        number = int(value, 0) if isinstance(value, str) and value.startswith(('0x', '-0x')) else int(value)
        low, high = (-(1 << (bits-1)), 1 << (bits-1)) if signed else (0, 1 << bits)
        if bits < 8 or bits > 256 or bits % 8 or not low <= number < high:
            raise ValueError(f'{number} does not fit {typ}')
        return _word(number)
    raise ValueError(f'Unsupported input ABI type: {typ}; encode raw calldata explicitly')


def abi_encode(types, values):
    if len(types) != len(values):
        raise ValueError('ABI argument count mismatch')
    return b''.join(_encode_static(t, v) for t, v in zip(types, values))


@lru_cache(maxsize=256)
def _signature(signature):
    start = signature.index('(')
    if not signature.endswith(')'):
        raise ValueError('Invalid function signature')
    return keccak256(signature.encode())[:4], tuple(_split_types(signature[start+1:-1]))


def encode_call(signature, args=()):
    # A reviewed deployment can expose a storage getter whose source-level name
    # is unavailable. Preserve its selector and do not invent an ABI name.
    if isinstance(signature, str) and re.fullmatch(r'0x[0-9a-fA-F]{8}', signature):
        if args:
            raise ValueError('Selector-only calls cannot accept untyped arguments')
        return signature.lower()
    selector, types = _signature(signature)
    return '0x'+(selector+abi_encode(types, args)).hex()


def _is_hex(value, size=None):
    return isinstance(value, str) and bool(re.fullmatch(r'0x(?:[0-9a-fA-F]{2})*', value)) and (size is None or len(value) == 2+2*size)


class HyperSyncError(CaptureError):
    pass


class HyperSync:
    """Ordered binary pages with fixed-block validation and shared quota pacing."""
    URL = 'https://robinhood.hypersync.xyz'

    def __init__(self, token, *, block_number=None, block_hash=None,
                 max_num_logs=50000, timeout=30, attempts=12):
        if not isinstance(token, str) or not token.strip() or any(c in token for c in '\r\n'):
            raise HyperSyncError('ENVIO_API_TOKEN is missing or invalid')
        if not 1 <= max_num_logs <= 1000000 or not 0 < timeout <= 60 or not 1 <= attempts <= 30:
            raise HyperSyncError('Invalid HyperSync request limits')
        if (block_number is None) != (block_hash is None):
            raise HyperSyncError('Snapshot number and hash must be supplied together')
        self.block_number = self._number(block_number) if block_number is not None else None
        self.block_hash = self._hex(block_hash, 32) if block_hash is not None else None
        self.max_num_logs, self.timeout, self.attempts = max_num_logs, timeout, attempts
        self.on_progress, self._verified, self._next_request_at = None, False, 0.0
        try:
            import hypersync

            self._sdk = hypersync
            self._client = hypersync.HypersyncClient(hypersync.ClientConfig(
                url=self.URL, api_token=token, http_req_timeout_millis=int(timeout * 1000),
                max_num_retries=0, proactive_rate_limit_sleep=False))
        except Exception as exc:
            raise HyperSyncError('Cannot initialize HyperSync SDK: ' + type(exc).__name__) from None
        self.stats = dict(requests=0, retries=0, pages=0, logs=0, seconds=0.0,
            server_ms=0, budget_sleep_seconds=0.0, rate_limit={},
            request_count_scope='SDK calls; binary query negotiation can add HTTP requests')

    @staticmethod
    def _number(value):
        if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]+', value):
            value = int(value, 16)
        if type(value) is not int or value < 0:
            raise HyperSyncError('Invalid HyperSync integer')
        return value

    @staticmethod
    def _hex(value, size=None):
        pattern = r'0x(?:[0-9a-fA-F]{2})*' if size is None else r'0x[0-9a-fA-F]{%d}' % (2 * size)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise HyperSyncError('Invalid HyperSync hex field')
        return value.lower()

    def _wait_budget(self):
        remaining = self._next_request_at - time.monotonic()
        if remaining > 5:
            say(f'History waiting {remaining:.0f}s for the provider rate window')
        while self._next_request_at > time.monotonic():
            before = time.monotonic()
            time.sleep(min(60, max(0, self._next_request_at - before)))
            self.stats['budget_sleep_seconds'] += time.monotonic() - before

    async def _get(self, query):
        return await asyncio.wait_for(self._client.get_with_rate_limit(query), self.timeout + 5)

    def _request(self, loop, query):
        failure = 'rate_limit'
        for attempt in range(self.attempts):
            self._wait_budget()
            started = time.monotonic()
            self._next_request_at = started + 4.2  # Current free window: 15 requests/minute.
            self.stats['requests'] += 1
            try:
                response, rate = loop.run_until_complete(self._get(query))
                self.stats['rate_limit'] = {name: getattr(rate, name, None)
                    for name in ('limit', 'remaining', 'reset_secs', 'cost')}
                info = self.stats['rate_limit']
                remaining, cost, reset = info['remaining'], info['cost'], info['reset_secs']
                exhausted = remaining is not None and remaining < max(1, cost or 1)
                if response is None or exhausted:
                    delay = max(1, reset + 1) if isinstance(reset, (int, float)) and reset >= 0 else 60
                    self._next_request_at = max(self._next_request_at, time.monotonic() + delay)
                if response is not None:
                    self.stats['server_ms'] += self._number(response.total_execution_time)
                    return response
                failure = 'rate_limit'
            except Exception as exc:
                failure = type(exc).__name__
                # Native errors may omit structured quota information. Wait a
                # full window without printing provider errors or credentials.
                self._next_request_at = max(self._next_request_at, time.monotonic() + 60)
            finally:
                self.stats['seconds'] += time.monotonic() - started
            if attempt + 1 < self.attempts:
                self.stats['retries'] += 1
        raise HyperSyncError('HyperSync SDK request failed after bounded retries (' + failure + ')') from None

    def get_logs(self, flt, from_block, to_block):
        """Yield all ordered logs; checkpoint only after a page is fully consumed."""
        start, end = self._number(from_block), self._number(to_block) + 1
        if start >= end or (self.block_number is not None and end - 1 > self.block_number):
            raise HyperSyncError('Invalid HyperSync block interval')
        if not isinstance(flt, dict) or set(flt) - {'address', 'topics'}:
            raise HyperSyncError('HyperSync filter supports only address and topics')
        addresses = flt.get('address', [])
        addresses = [addresses] if isinstance(addresses, str) else addresses
        addresses = [self._hex(a, 20) for a in addresses]
        topics = []
        for item in flt.get('topics', []):
            item = [] if item is None else [item] if isinstance(item, str) else item
            topics.append([] if None in item else [self._hex(t, 32) for t in item])
        if len(topics) > 4:
            raise HyperSyncError('Invalid HyperSync topic filter')
        hypersync = self._sdk
        fields = [hypersync.LogField(name) for name in ('block_number', 'block_hash',
            'transaction_index', 'transaction_hash', 'log_index', 'address', 'data',
            'topic0', 'topic1', 'topic2', 'topic3', 'removed')]
        loop, previous, previous_hash = asyncio.new_event_loop(), None, None
        last_progress = time.monotonic()
        try:
            if not self._verified and self.block_number is not None:
                n = self.block_number
                result = self._request(loop, hypersync.Query(from_block=n, to_block=n + 1,
                    include_all_blocks=True, field_selection=hypersync.FieldSelection(
                        block=[hypersync.BlockField.NUMBER, hypersync.BlockField.HASH])))
                blocks = result.data.blocks
                if (self._number(result.archive_height) < n or result.next_block != n + 1
                        or len(blocks) != 1 or blocks[0].number != n
                        or self._hex(blocks[0].hash, 32) != self.block_hash):
                    raise HyperSyncError('HyperSync snapshot block hash mismatch')
                self._verified = True
            while start < end:
                response = self._request(loop, hypersync.Query(from_block=start, to_block=end,
                    max_num_logs=self.max_num_logs, max_num_blocks=self.max_num_logs,
                    max_num_transactions=self.max_num_logs, max_num_traces=self.max_num_logs,
                    join_mode=hypersync.JoinMode.JOIN_NOTHING,
                    logs=[hypersync.LogSelection(address=addresses, topics=topics)],
                    field_selection=hypersync.FieldSelection(log=fields)))
                next_block = self._number(response.next_block)
                if self._number(response.archive_height) < end - 1 or not start < next_block <= end:
                    raise HyperSyncError('HyperSync archive or page range does not cover the requested history')
                for log in response.data.logs:
                    number = self._number(log.block_number)
                    tx, index = self._number(log.transaction_index), self._number(log.log_index)
                    order, block_hash = (number, tx, index), self._hex(log.block_hash, 32)
                    if (not start <= number < next_block or log.removed is True
                            or (number == self.block_number and block_hash != self.block_hash)
                            or (previous is not None and (order <= previous or (number == previous[0]
                                and (index <= previous[2] or block_hash != previous_hash))))):
                        raise HyperSyncError('HyperSync log ordering, block hash, or page bounds mismatch')
                    address, values = self._hex(log.address, 20), list(log.topics)
                    while values and values[-1] is None:
                        values.pop()
                    values = [self._hex(value, 32) for value in values]
                    if ((addresses and address not in addresses) or any(choices and
                            (i >= len(values) or values[i] not in choices) for i, choices in enumerate(topics))):
                        raise HyperSyncError('HyperSync log does not match its filter')
                    previous, previous_hash = order, block_hash
                    yield {'blockNumber': hex(number), 'blockHash': block_hash,
                        'transactionHash': self._hex(log.transaction_hash, 32),
                        'transactionIndex': hex(tx), 'logIndex': hex(index), 'address': address,
                        'data': self._hex(log.data), 'topics': values, 'removed': False}
                    self.stats['logs'] += 1
                self.stats['pages'] += 1
                if self.on_progress is not None:
                    self.on_progress(next_block)
                if time.monotonic() - last_progress >= 20 or next_block == end:
                    say(f'History through block {next_block-1:,}/{end-1:,}; '
                        f'{self.stats["logs"]:,} logs; {self.stats["requests"]:,} SDK calls')
                    last_progress = time.monotonic()
                start = next_block
        finally:
            loop.close()


class RPCClient:
    """Bounded requests, ordered batch results, no credentials in exported data."""
    def __init__(self, url, *, batch_size=100, timeout=60, retries=5, rps=5):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ('https', 'http') or not parsed.netloc:
            raise CaptureError('ROBINHOOD_RPC_URL must be an HTTP(S) RPC URL')
        self.url = url
        self.batch_size, self.timeout, self.retries = batch_size, timeout, retries
        self.rps = rps
        self._ids = itertools.count(1)
        self._id_lock, self._rate_lock, self._stats_lock = threading.Lock(), threading.Lock(), threading.Lock()
        self._next_request = 0.0
        self.stats = Counter()
        self.abort = threading.Event()
        self._secrets = [url]
        self._secrets.extend(part for part in parsed.path.split('/') if len(part) >= 16)
        self._secrets.extend(v for _, v in urllib.parse.parse_qsl(parsed.query) if v)

    def redact(self, text):
        for secret in self._secrets:
            text = str(text).replace(secret, '<redacted>')
        return str(text)[:1500]

    def _rate_limit(self, cost=1):
        if self.rps <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            delay = max(0, self._next_request-now)
            self._next_request = max(now, self._next_request)+cost/self.rps
        if delay:
            time.sleep(delay)

    def _post(self, payload):
        body = json.dumps(payload, separators=(',', ':')).encode()
        last = 'unknown failure'
        method = payload.get('method', 'RPC') if isinstance(payload, dict) else 'RPC batch'
        last_timeout = False
        last_http_code = None
        for attempt in range(self.retries+1):
            if self.abort.is_set():
                raise CaptureError('Capture cancelled after a fatal RPC failure')
            self._rate_limit(len(payload) if isinstance(payload, list) else 1)
            req = urllib.request.Request(self.url, data=body, headers={
                'Content-Type':'application/json', 'User-Agent':'robinhood-offline-snapshot/1.0'})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=ssl.create_default_context(cafile="/etc/ssl/cert.pem" if Path("/etc/ssl/cert.pem").is_file() else None)) as response:
                    raw = response.read()
                result = json.loads(raw)
                with self._stats_lock:
                    self.stats['http_requests'] += 1
                    self.stats['response_bytes'] += len(raw)
                stale_layer = None
                for item in result if isinstance(result,list) else [result]:
                    if not isinstance(item,dict):
                        continue
                    error = item.get('error',{})
                    if not isinstance(error, dict):
                        self.abort.set()
                        raise CaptureError('Malformed JSON-RPC error envelope')
                    error_message = str(error.get('message', ''))
                    node_error = RPCError(method, error.get('code'), error_message)
                    if node_error.is_state_unavailable or node_error.is_access_rejected:
                        self.abort.set()
                    if node_error.is_stale_layer:
                        stale_layer = node_error
                    if error.get('code') == 429 or (error.get('code') == -32005 and any(x in error_message.lower() for x in ('rate','compute unit','throughput'))):
                        raise urllib.error.HTTPError(self.url,429,'RPC throughput exceeded',{},None)
                if stale_layer is not None and not self.abort.is_set():
                    if attempt == self.retries:
                        with self._stats_lock:
                            self.stats['stale_layer_failures'] += 1
                        raise stale_layer
                    with self._stats_lock:
                        self.stats['stale_layer_retries'] += 1
                    # The body and JSON-RPC IDs are unchanged. Every historical
                    # call keeps its original block hash and requireCanonical.
                    time.sleep(min(15.0, 0.5 * 2 ** attempt) + random.random() / 4)
                    continue
                return result
            except urllib.error.HTTPError as exc:
                last = f'HTTP {exc.code}: {self.redact(exc.reason)}'
                last_http_code = exc.code
                last_timeout = exc.code in (408, 504)
                if exc.code in (401, 402, 403):
                    self.abort.set()
                    raise CaptureError('RPC authorization/plan access rejected: '+last) from None
                if exc.code == 413 or (method == 'eth_getLogs' and exc.code in (408, 504)):
                    # Retrying the same oversized log range or batch is wasteful;
                    # its caller can split it without changing the pinned block.
                    raise RPCError(method, exc.code, last+' (request/response size or timeout limit)') from None
                if exc.code not in (408, 429, 500, 502, 503, 504):
                    raise CaptureError(last) from None
                if exc.code == 429:
                    with self._rate_lock:
                        self._next_request = max(self._next_request, time.monotonic()+2)
                    with self._stats_lock:
                        self.stats['rate_limit_retries'] += 1
                retry_after = exc.headers.get('Retry-After') if exc.headers else None
                try:
                    delay = float(retry_after)
                except (TypeError, ValueError):
                    delay = min(15.0, 0.5*2**attempt)+random.random()/4
            except (urllib.error.URLError, TimeoutError, OSError, http.client.IncompleteRead, json.JSONDecodeError) as exc:
                last = self.redact(exc)
                last_http_code = None
                last_timeout = isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError) or 'timed out' in str(exc).lower()
                if method == 'eth_getLogs' and last_timeout:
                    raise RPCError(method, -32002, 'RPC transport timeout: '+last) from None
                delay = min(15.0, 0.5*2**attempt)+random.random()/4
            if attempt < self.retries:
                time.sleep(min(max(delay, 0), 60))
        if last_timeout:
            raise RPCError(method, last_http_code or -32002, 'RPC transport timeout after retries: '+last)
        raise CaptureError('RPC transport failed after retries: '+last)

    def _requests(self, jobs):
        with self._id_lock:
            return [{'jsonrpc':'2.0', 'id':next(self._ids), 'method':m, 'params':p} for m,p in jobs]

    def _read(self, request, reply):
        if not isinstance(reply, dict) or type(reply.get('id')) is not int or reply.get('id') != request['id']:
            self.abort.set()
            raise CaptureError('RPC response ID mismatch')
        if reply.get('jsonrpc', '2.0') != '2.0' or ('error' in reply and 'result' in reply):
            self.abort.set()
            raise CaptureError('Malformed JSON-RPC response envelope')
        if 'error' in reply:
            error = reply['error']
            if not isinstance(error, dict):
                self.abort.set()
                raise CaptureError('Malformed JSON-RPC error envelope')
            exc = RPCError(request['method'], error.get('code'), self.redact(error.get('message', error)))
            if exc.is_state_unavailable or exc.is_access_rejected:
                self.abort.set()
            raise exc
        if 'result' not in reply:
            self.abort.set()
            raise CaptureError('RPC response has neither result nor error')
        with self._stats_lock:
            self.stats['rpc_calls'] += 1
        return reply['result']

    def raw(self, method, params):
        request = self._requests([(method, params)])[0]
        return self._read(request, self._post(request))

    def batch(self, jobs, *, allow_failure=False):
        jobs = list(jobs)
        output = []
        for start in range(0, len(jobs), self.batch_size):
            requests = self._requests(jobs[start:start+self.batch_size])
            try:
                if len(requests) == 1:
                    replies = [self._post(requests[0])]
                else:
                    replies = self._post(requests)
            except RPCError as exc:
                if len(requests) <= 1 or not exc.is_limit or self.abort.is_set():
                    raise
                middle = len(requests)//2
                for part in (requests[:middle], requests[middle:]):
                    output.extend(self.batch([(r['method'], r['params']) for r in part], allow_failure=allow_failure))
                continue
            if not isinstance(replies, list):
                error = replies.get('error', {}) if isinstance(replies, dict) else {}
                if not isinstance(error, dict):
                    self.abort.set()
                    raise CaptureError('Malformed JSON-RPC batch error envelope')
                message = str(error.get('message', 'Batch response was not an array'))
                node_error = RPCError('RPC batch', error.get('code'), self.redact(message))
                if node_error.is_state_unavailable or node_error.is_access_rejected:
                    self.abort.set()
                    raise node_error
                if len(requests) > 1 and not self.abort.is_set() and any(t in message.lower() for t in ('batch', 'too many', 'limit')):
                    # Split without changing state block or allowing silent per-item loss.
                    middle = len(requests)//2
                    first = [(r['method'],r['params']) for r in requests[:middle]]
                    second = [(r['method'],r['params']) for r in requests[middle:]]
                    output.extend(self.batch(first, allow_failure=allow_failure))
                    output.extend(self.batch(second, allow_failure=allow_failure))
                    continue
                raise CaptureError(self.redact(message))
            ids = [r.get('id') for r in replies if isinstance(r, dict)]
            if len(ids) != len(replies) or any(type(i) is not int for i in ids) or len(set(ids)) != len(ids) or set(ids) != {r['id'] for r in requests}:
                self.abort.set()
                raise CaptureError('Missing, duplicate or unexpected RPC batch response IDs')
            index = {r['id']:r for r in replies}
            for request in requests:
                try:
                    output.append(self._read(request, index[request['id']]))
                except RPCError as exc:
                    if not allow_failure or not exc.is_revert or self.abort.is_set():
                        raise
                    output.append(None)
        return output


class CaptureContext:
    def __init__(self, rpc, header, *, log_span=2_000_000, log_cap=10_000, call_gas=0, use_multicall=True):
        self.rpc = rpc
        self.block_number = int(header['number'], 16)
        self.block_hash = header['hash'].lower()
        self.block_timestamp = int(header['timestamp'], 16)
        self.block_ref = {'blockHash':self.block_hash, 'requireCanonical':True}
        self.log_span, self.log_cap, self.call_gas = log_span, log_cap, call_gas
        self.chain_id = CHAIN_ID
        self._hash_cache, self._hash_lock = {}, threading.Lock()
        self._multicall_enabled = use_multicall
        self._multicall_lock = threading.Lock()
        self._multicall_verified = None
        self._multicall_batch = 1024
        self._call_cache = {}
        self._code_cache = {}

    keccak256 = staticmethod(keccak256)

    def raw(self, method, params):
        return self.rpc.raw(method, params)

    def _call_params(self, address, signature, args):
        request = {'to':address, 'data':encode_call(signature, args)}
        if self.call_gas:
            request['gas'] = hex(self.call_gas)
        return [request, self.block_ref]

    def call(self, address, signature, args=()):
        key = (address.lower(), signature, tuple(args))
        if key in self._call_cache:
            value = self._call_cache[key]
            if value is None:
                raise RPCError('eth_call', 3, 'execution reverted (cached)')
        else:
            value = self.raw('eth_call', self._call_params(address, signature, args))
        if not _is_hex(value):
            raise CaptureError(f'Malformed eth_call return from {address} for {signature}')
        return value

    def try_call(self, address, signature, args=()):
        try:
            result = self.call(address, signature, args)
            return result if result != '0x' else None
        except RPCError as exc:
            if exc.is_revert and not self.rpc.abort.is_set():
                return None
            raise

    def calls(self, jobs, allow_failure=False):
        jobs = list(jobs)
        keys = [(a.lower(), s, tuple(v)) for a,s,v in jobs]
        if keys and all(key in self._call_cache for key in keys):
            values = [self._call_cache[key] for key in keys]
            if not allow_failure and any(value is None for value in values):
                raise RPCError('eth_call', 3, 'execution reverted (cached)')
            return values
        coalesce = globals().get('multicall_getter_calls')
        if len(jobs) > 1 and self._multicall_enabled and coalesce is not None:
            values = coalesce(self,jobs,allow_failure=allow_failure)
            if values is not None:
                return values
        jobs = [('eth_call',self._call_params(a,s,v)) for a,s,v in jobs]
        values = self.rpc.batch(jobs, allow_failure=allow_failure)
        if any(value is not None and not _is_hex(value) for value in values):
            raise CaptureError('Malformed eth_call batch return')
        return values

    def code(self, address):
        if address in self._code_cache:
            return self._code_cache[address]
        value = self.raw('eth_getCode',[address,self.block_ref])
        if not _is_hex(value):
            raise CaptureError('Malformed bytecode response')
        # Pool runtimes are often identical but addresses are not. Retaining
        # every hex runtime made long full-chain captures grow without bound.
        with self._hash_lock:
            self._code_cache[address] = value
            if len(self._code_cache) > 1024:
                self._code_cache.pop(next(iter(self._code_cache)))
        return value

    def codehash(self, address):
        address = address.lower()
        with self._hash_lock:
            cached = self._hash_cache.get(address)
        if cached is not None:
            return cached
        code = self.code(address)
        value = '0x'+keccak256(bytes.fromhex(code[2:])).hex()
        with self._hash_lock:
            self._hash_cache[address] = value
            if len(self._hash_cache) > 8192:
                self._hash_cache.pop(next(iter(self._hash_cache)))
        return value

    def get_logs(self, flt, from_block, to_block):
        """Read canonical history through HyperSync without any on-disk cache."""
        start, end = int(from_block), int(to_block)
        if not 0 <= start <= end + 1 or end > self.block_number:
            raise CaptureError('Invalid discovery block range')
        return [] if start > end else self.history.get_logs(flt, start, end)




def fetch_receipts(rpc, header):
    if not isinstance(header,dict) or not isinstance(header.get('transactions'),list):
        raise CaptureError('Invalid full block response')
    txs = header['transactions']
    tx_hashes = [tx['hash'] if isinstance(tx,dict) else tx for tx in txs]
    try:
        receipts = rpc.raw('eth_getBlockReceipts',[header['number']])
    except RPCError as exc:
        if exc.code not in (-32601,-32602) and not any(t in exc.message.lower() for t in ('not supported','method not found','not available')):
            raise
        receipts = rpc.batch([('eth_getTransactionReceipt',[h]) for h in tx_hashes])
    if not isinstance(receipts,list) or len(receipts) != len(tx_hashes) or any(not isinstance(r,dict) for r in receipts):
        raise CaptureError('Missing block receipts')
    if {r['transactionHash'] for r in receipts} != set(tx_hashes):
        raise CaptureError('Receipt/transaction correspondence mismatch')
    receipts.sort(key=lambda r:int(r['transactionIndex'],16))
    next_log_index = 0
    for index, receipt in enumerate(receipts):
        if receipt['blockHash'].lower() != header['hash'].lower() or int(receipt['blockNumber'],16) != int(header['number'],16):
            raise CaptureError('Receipt block mismatch')
        if int(receipt['transactionIndex'],16) != index or receipt['transactionHash'] != tx_hashes[index]:
            raise CaptureError('Receipt ordering mismatch')
        for log in receipt['logs']:
            if (log.get('removed')
                    or int(log['logIndex'],16) != next_log_index
                    or int(log['blockNumber'],16) != int(header['number'],16)
                    or int(log['transactionIndex'],16) != index
                    or log['blockHash'].lower() != header['hash'].lower()
                    or log['transactionHash'] != receipt['transactionHash']):
                raise CaptureError('Invalid or duplicate receipt log')
            next_log_index += 1
    return receipts


def normalized(value):
    """Lossless portable quantities; do not apply to raw RPC transaction objects."""
    if isinstance(value,bool) or value is None:
        return value
    if isinstance(value,int):
        return str(value)
    if isinstance(value,float):
        raise CaptureError('Floating-point state is not allowed in an exact snapshot')
    if isinstance(value,dict):
        return {str(k):normalized(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)):
        return [normalized(x) for x in value]
    if isinstance(value,bytes):
        return '0x'+value.hex()
    return value


def say(message):
    print(message, file=sys.stderr, flush=True)


def bounded_map(function, items, workers):
    """At most 2*workers outstanding jobs; no million-Future allocation."""
    items = iter(items)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending = set()
        for _ in range(2*workers):
            try:
                pending.add(executor.submit(function,next(items)))
            except StopIteration:
                break
        while pending:
            done, pending = wait(pending,return_when=FIRST_COMPLETED)
            for future in done:
                yield future.result()
                try:
                    pending.add(executor.submit(function,next(items)))
                except StopIteration:
                    pass


# Multicall3 changes msg.sender. Core adapters whitelist documented storage
# getters; the prefetch planners also authorize canonical fee getters and
# assume ordinary ERC20 metadata/balances are caller-independent. Unknown
# hooks and quote methods retain direct calls and incomplete coverage.
MC3_ADDRESS = "0xca11bde05977b3631167028862be2a173976ca11"
MC3_RUNTIME_HASH = "0xd5c15df687b16f2ff992fc8d767b4216323184a2bbc6ee2f9c398c318e770891"
MC3_RUNTIME_BYTES = 3808
MC3_SOURCES = [
    "https://github.com/mds1/multicall3/blob/b667d67ecfa5361a81e8f110234ce242613b0012/README.md#new-deployments",
    "https://github.com/mds1/multicall3/blob/b667d67ecfa5361a81e8f110234ce242613b0012/src/Multicall3.sol",
    "https://github.com/ethereum-optimism/optimism/blob/develop/packages/contracts-bedrock/src/libraries/Preinstalls.sol",
]
# The first source's RLP transaction.data has a 32-byte constructor that
# CODECOPYs exactly 0xee0 bytes from offset0x20 and RETURNs them. Its runtime
# equals Optimism's MultiCall3Code byte-for-byte; keccak256 is the above hash.
_MC3_GETTERS = frozenset((
    "tickBitmap(int16)", "ticks(int24)",
    "getTickBitmap(bytes32,int16)", "getTickInfo(bytes32,int24)",
    "getBin(uint24)", "getPriceFromId(uint24)",
    "tickTreeRoot()", "tickTreeSecondLayer(int16)", "tickTable(int16)",
))


def _mc3_encode(jobs):
    """ABI aggregate3((address,bool,bytes)[]) with allowFailure=True per item."""
    tails, offsets = [], []
    position = 32 * len(jobs)
    for address, signature, args in jobs:
        data = bytes.fromhex(encode_call(signature, args)[2:])
        item = (bytes(12) + bytes.fromhex(address[2:]) + _word(1) + _word(96)
                + _word(len(data)) + data + bytes((-len(data)) % 32))
        offsets.append(_word(position))
        tails.append(item)
        position += len(item)
    return "0x82ad56cb" + (_word(32) + _word(len(jobs)) + b"".join(offsets) + b"".join(tails)).hex()


def _mc3_decode(encoded, count):
    """Strict canonical Result[] decoder: rejects truncation and bad offsets."""
    if not _is_hex(encoded):
        raise CaptureError("Malformed Multicall3 hex response")
    data = bytes.fromhex(encoded[2:])
    if len(data) % 32:
        raise CaptureError("Unaligned Multicall3 response")

    def word(offset):
        if offset < 0 or offset + 32 > len(data):
            raise CaptureError("Truncated Multicall3 response")
        return int.from_bytes(data[offset:offset + 32], "big")

    if word(0) != 32 or word(32) != count:
        raise CaptureError("Multicall3 response count/offset mismatch")
    head = 64
    next_item = head + 32 * count
    results = []
    for index in range(count):
        start = head + word(head + 32 * index)
        if start != next_item or start % 32:
            raise CaptureError("Non-canonical Multicall3 result offset")
        succeeded = word(start)
        if succeeded not in (0, 1) or word(start + 32) != 64:
            raise CaptureError("Malformed Multicall3 result tuple")
        size = word(start + 64)
        payload = start + 96
        end = payload + size
        next_item = end + (-size) % 32
        if next_item > len(data) or any(data[end:next_item]):
            raise CaptureError("Truncated or non-canonical Multicall3 result bytes")
        results.append((bool(succeeded), "0x" + data[payload:end].hex()))
    if next_item != len(data):
        raise CaptureError("Trailing bytes in Multicall3 response")
    return results


def _mc3_direct(ctx, jobs, allow_failure):
    """Bypass CaptureContext.calls to avoid recursively invoking multicall."""
    if ctx.rpc.abort.is_set():
        raise CaptureError("Capture aborted before direct getter retry")
    values = ctx.rpc.batch(
        [("eth_call", ctx._call_params(address, signature, args)) for address, signature, args in jobs],
        allow_failure=allow_failure,
    )
    if len(values) != len(jobs) or any(x is not None and not _is_hex(x) for x in values):
        raise CaptureError("Malformed direct getter retry response")
    return values


def _mc3_chunk(ctx, jobs, allow_failure):
    if ctx.rpc.abort.is_set():
        raise CaptureError("Capture aborted before Multicall3 request")
    request = {"to": MC3_ADDRESS, "data": _mc3_encode(jobs)}
    if ctx.call_gas:
        request["gas"] = hex(ctx.call_gas)
    try:
        response = ctx.raw("eth_call", [request, ctx.block_ref])
    except RPCError as exc:
        # Never reinterpret missing archive data, auth rejection, malformed RPC,
        # or exhausted provider throughput as a pool's failed getter.
        if ctx.rpc.abort.is_set() or not (exc.is_limit or exc.is_revert):
            raise
        if len(jobs) <= 1:
            return _mc3_direct(ctx, jobs, allow_failure)
        split = len(jobs) // 2
        with ctx._multicall_lock:
            ctx._multicall_batch = min(ctx._multicall_batch, max(1, split))
        return (_mc3_chunk(ctx, jobs[:split], allow_failure)
                + _mc3_chunk(ctx, jobs[split:], allow_failure))
    decoded = _mc3_decode(response, len(jobs))
    results = [value if success else None for success, value in decoded]
    failed_indices = [i for i, (success, _) in enumerate(decoded) if not success]
    if failed_indices:
        # An aggregate subcall may run out of gas or revert. Retry in its original
        # direct-call context; RPC.batch preserves the actual fatal/revert class.
        retried = _mc3_direct(ctx, [jobs[i] for i in failed_indices], allow_failure)
        for index, value in zip(failed_indices, retried):
            results[index] = value
    return results


def multicall_getter_calls(ctx, jobs, allow_failure=False):
    """Return ordered raw results, or None when ordinary RPC batching is needed.

    Every read, including helper bytecode verification, uses ctx.block_ref.
    Only the exact canonical runtime hash is accepted. No deployment is made.
    """
    jobs = list(jobs)
    if not jobs:
        return []
    if (not getattr(ctx, "_multicall_enabled", True) or len(jobs) < 2
            or any(signature not in _MC3_GETTERS for _, signature, _ in jobs)):
        return None
    if ctx.rpc.abort.is_set():
        raise CaptureError("Capture aborted before Multicall3 verification")
    with ctx._multicall_lock:
        if ctx._multicall_verified is None:
            code = ctx.code(MC3_ADDRESS)
            ctx._multicall_verified = (
                len(code) == 2 + MC3_RUNTIME_BYTES * 2
                and "0x" + keccak256(bytes.fromhex(code[2:])).hex() == MC3_RUNTIME_HASH
            )
        verified = ctx._multicall_verified
    if not verified:
        return None
    output = []
    start = 0
    while start < len(jobs):
        size = max(1, int(ctx._multicall_batch))
        chunk = jobs[start:start + size]
        output.extend(_mc3_chunk(ctx, chunk, allow_failure))
        start += len(chunk)
    return output


# Discovery scans recognized event signatures globally, without an address allowlist.
# Unknown signatures and eventless deployments remain explicit coverage gaps.


DISCOVERY_TOPICS = {'PairCreated(address,address,address,uint256)': '0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9',
 'PoolCreated(address,address,bool,address,uint256)': '0x2128d88d14c80cb081c1252a5acff7a264671bf199ce226b53788fb26065005e',
 'PoolCreated(address,address,uint24,int24,address)': '0x783cca1c0412dd0d695e784568c96da2e9c22ff989357a2e8b1d9b2b4e6b7118',
 'PoolCreated(address,address,int24,address)': '0xab0d57f0df537bb25e80245ef7748fa62353808c54d6e528a9dd20887aed9ac2',
 'Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)': '0xdd466e674ea557f56295e2d0218a125ea4b4f0f6f3307b95f85e6110838d6438',
 'PoolInitialized(bytes32,(address,address,bytes32),int32,uint96)': '0x5e4688b340694b7c7fd30047fd082117dc46e32acfbf81a44bb1fac0ae65154d',
 'LBPairCreated(address,address,uint256,address,uint256)': '0x2c8d104b27c6b7f4492017a6f5cf3803043688934ebcaa6a03540beeaf976aff',
 'PairCreated(address,address,bool,address,uint256)': '0xc4805696c66d7cf352fc1d6bb633ad5ee82f6cb577c453024b6e0eb8306c6fc9',
 'Pool(address,address,address)': '0x91ccaa7a278130b65168c3a0c8d3bcae84cf5e43704342bd3ec0b59e59c036db',
 'CustomPool(address,address,address,address)': '0x8a5f030f5fc13b04a1e4ef7c47177e3d76b0e80e1d9be9843db37caa5b7b9b8f'}

DISCOVERY_SOURCES = (
    "User-supplied Pasted text.txt: 61 factory candidates and one v4 manager; unverified.",
    "https://github.com/Uniswap/v2-core/blob/master/contracts/interfaces/IUniswapV2Factory.sol",
    "https://github.com/Uniswap/v3-core/blob/main/contracts/interfaces/IUniswapV3Factory.sol",
    "https://github.com/Uniswap/v4-core/blob/main/src/interfaces/IPoolManager.sol",
    "https://github.com/aerodrome-finance/contracts/blob/main/contracts/interfaces/factories/IPoolFactory.sol",
    "https://docs.algebra.finance/algebra-integral-documentation/algebra-integral-technical-reference/integration-process/interaction-with-pools/getting-data-from-pools",
    "https://docs.ekubo.org/reference/contracts/evm-v3/",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/interfaces/ICore.sol",
    "https://tech.ramses.xyz/contracts/reference/dlmm/deployments",
    "https://raw.githubusercontent.com/RamsesExchange/ramses-v3-contracts/c97cde6b6b782b617f77a1d12f30f066189166cd/contracts/DLMM/interfaces/IDLMMFactory.sol",
    "https://github.com/RamsesExchange/ramses-v3-contracts/blob/c97cde6b6b782b617f77a1d12f30f066189166cd/contracts/interfaces/IPairFactory.sol",
)

DISCOVERY_COVERAGE = {
    "method": "global_OR_of_recognized_creation_topic0_values",
    "from_block": 0,
    "address_allowlist": False,
    "runtime_implementation_validation": "performed_by_caller_after_discovery",
    "unrecognized_layout_policy": "retain_raw_creation_as_unsupported",
    "all_protocols_complete": False,
    "known_gaps": (
        "Unknown creation signatures and eventless custom AMMs.",
        "Generic CREATE/CREATE2 and proxy-upgrade contract classification.",
        "Undocumented Curve registries, metapool underlying routes, and unrecognized vault/manager event layouts.",
        "Launch/bonding-curve trading before graduation into a recognized AMM.",
        "A matching ABI or factory getter does not validate pricing math, hooks or fee semantics.",
    ),
}


# Each layout is an ordered static ABI tuple: (output_name, Solidity_type, indexed).
# The flattened static Ekubo PoolKey occupies three consecutive data words.
_DISCOVERY_LAYOUTS = (
    {
        "signature": "PairCreated(address,address,address,uint256)",
        "family": "v2",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("pool", "address", False), ("pool_count", "uint256", False)),
    },
    {
        "signature": "PoolCreated(address,address,bool,address,uint256)",
        "family": "solidly",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("stable", "bool", True), ("pool", "address", False),
                   ("pool_count", "uint256", False)),
    },
    {
        "signature": "PairCreated(address,address,bool,address,uint256)",
        "family": "solidly",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("stable", "bool", False), ("pool", "address", False),
                   ("pool_count", "uint256", False)),
        "evidence": "additional_legacy_Solidly_ABI_candidate_requires_identity_validation",
    },
    {
        "signature": "PoolCreated(address,address,uint24,int24,address)",
        "family": "v3",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("configured_fee", "uint24", True), ("tick_spacing", "int24", False),
                   ("pool", "address", False)),
    },
    {
        "signature": "PoolCreated(address,address,int24,address)",
        "family": "slipstream",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("tick_spacing", "int24", True), ("pool", "address", False)),
    },
    {
        "signature": "Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)",
        "family": "v4",
        "fields": (("pool_id", "bytes32", True), ("token0", "address", True),
                   ("token1", "address", True), ("configured_fee", "uint24", False),
                   ("tick_spacing", "int24", False), ("hooks", "address", False),
                   ("initial_sqrt_price_x96", "uint160", False), ("initial_tick", "int24", False)),
    },
    {
        "signature": "PoolInitialized(bytes32,(address,address,bytes32),int32,uint96)",
        "family": "ekubo",
        "fields": (("pool_id", "bytes32", False), ("token0", "address", False),
                   ("token1", "address", False), ("config", "bytes32", False),
                   ("initial_tick", "int32", False), ("initial_sqrt_ratio", "uint96", False)),
    },
    {
        "signature": "LBPairCreated(address,address,uint256,address,uint256)",
        "family": "dlmm",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("bin_step", "uint256", True), ("pool", "address", False),
                   ("pool_count", "uint256", False)),
    },
    {
        "signature": "Pool(address,address,address)",
        "family": "algebra",
        "fields": (("token0", "address", True), ("token1", "address", True),
                   ("pool", "address", False)),
    },
    {
        "signature": "CustomPool(address,address,address,address)",
        "family": "algebra",
        "fields": (("custom_deployer", "address", True), ("token0", "address", True),
                   ("token1", "address", True), ("pool", "address", False)),
    },
)

_DISCOVERY_ZERO = "0x" + "00" * 20
_DISCOVERY_RAMSES_LEGACY = "0x43b2bf9f33036a02fc7a00935571c2a6b0108e66"
_DISCOVERY_EKUBO_CORE = "0x00000000000014aa86c5d3c41765bb24e11bd701"
_DISCOVERY_RAMSES_DLMM = "0xdcd5f77697914e27f56fd263ef82923c8524abac"


class DiscoveryDecodeError(ValueError):
    """A matching topic was emitted with a layout this exporter cannot decode."""


class DiscoveryConsistencyError(RuntimeError):
    """The RPC stream cannot be treated as a canonical, bounded log sequence."""


def _discovery_hex(value, size=None, label="hex data"):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise DiscoveryDecodeError(label + " is not 0x-prefixed hex")
    if len(value) % 2:
        raise DiscoveryDecodeError(label + " has an odd number of hex digits")
    if any(c not in "0123456789abcdefABCDEF" for c in value[2:]):
        raise DiscoveryDecodeError(label + " contains non-hex characters")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise DiscoveryDecodeError(label + " contains non-hex characters") from exc
    if size is not None and len(raw) != size:
        raise DiscoveryDecodeError(label + " has an unexpected byte length")
    return raw


def _discovery_quantity(value, label):
    if isinstance(value, bool):
        raise DiscoveryConsistencyError(label + " is a Boolean, not an RPC quantity")
    if isinstance(value, int):
        out = value
    elif isinstance(value, str) and value.startswith("0x"):
        try:
            out = int(value, 16)
        except ValueError as exc:
            raise DiscoveryConsistencyError(label + " is malformed") from exc
    else:
        raise DiscoveryConsistencyError(label + " is missing or malformed")
    if out < 0:
        raise DiscoveryConsistencyError(label + " must be nonnegative")
    return out


def _discovery_abi_word(raw, solidity_type):
    if len(raw) != 32:
        raise DiscoveryDecodeError("ABI scalar is not one 32-byte word")
    unsigned = int.from_bytes(raw, "big")
    if solidity_type == "address":
        if unsigned >> 160:
            raise DiscoveryDecodeError("address has nonzero ABI padding")
        return "0x" + raw[-20:].hex()
    if solidity_type == "bytes32":
        return "0x" + raw.hex()
    if solidity_type == "bool":
        if unsigned not in (0, 1):
            raise DiscoveryDecodeError("Boolean ABI word is neither zero nor one")
        return bool(unsigned)
    if solidity_type.startswith("uint"):
        bits = int(solidity_type[4:])
        if bits < 8 or bits > 256 or bits % 8 or unsigned >= 1 << bits:
            raise DiscoveryDecodeError("invalid " + solidity_type + " ABI word")
        return unsigned
    if solidity_type.startswith("int"):
        bits = int(solidity_type[3:])
        if bits < 8 or bits > 256 or bits % 8:
            raise DiscoveryDecodeError("invalid signed Solidity scalar type")
        value = unsigned & ((1 << bits) - 1)
        if value & (1 << (bits - 1)):
            value -= 1 << bits
        if unsigned != value % (1 << 256):
            raise DiscoveryDecodeError(solidity_type + " is not canonically sign-extended")
        return value
    raise DiscoveryDecodeError("unsupported Solidity type " + solidity_type)


def decode_creation_log(log, layout):
    """Decode only an exact, static, recognized ABI; never truncate bad data."""
    topics = log.get("topics")
    if not isinstance(topics, list):
        raise DiscoveryDecodeError("topics is not an array")
    wanted_topics = 1 + sum(indexed for _, _, indexed in layout["fields"])
    if len(topics) != wanted_topics:
        raise DiscoveryDecodeError("unexpected indexed-argument count")
    topic_words = [_discovery_hex(x, 32, "event topic") for x in topics]
    if "0x" + topic_words[0].hex() != DISCOVERY_TOPICS[layout["signature"]]:
        raise DiscoveryDecodeError("topic0 does not match the selected event")
    data = _discovery_hex(log.get("data"), label="event data")
    wanted_words = sum(not indexed for _, _, indexed in layout["fields"])
    if len(data) != wanted_words * 32:
        raise DiscoveryDecodeError("unexpected non-indexed argument length")
    values, topic_i, data_i = {}, 1, 0
    for name, kind, indexed in layout["fields"]:
        if indexed:
            raw = topic_words[topic_i]
            topic_i += 1
        else:
            raw = data[data_i * 32:(data_i + 1) * 32]
            data_i += 1
        values[name] = _discovery_abi_word(raw, kind)
    if values["token0"] == values["token1"]:
        raise DiscoveryDecodeError("creation claims two identical tokens")
    if layout["family"] not in ("v4", "ekubo"):
        if _DISCOVERY_ZERO in (values["token0"], values["token1"], values["pool"]):
            raise DiscoveryDecodeError("contract-pool creation contains a zero token or pool address")
    if "tick_spacing" in values and values["tick_spacing"] <= 0:
        raise DiscoveryDecodeError("concentrated-liquidity tick spacing is not positive")
    return values


def _unsupported_creation(log, emitter, error, signature=None):
    return {
        "family": "unsupported",
        "address": emitter,
        "pool_key": str(log.get("transactionHash", "missing_tx_hash")).lower()
                    + ":" + str(log.get("logIndex", "missing_log_index")).lower(),
        "factory": emitter,
        "tokens": [],
        "parameters": {},
        "creation": log,
        "discovery_error": str(error),
        "discovery": {"method": "global_creation_topic_scan",
                      "event_signature": signature,
                      "implementation_validated": False},
    }


def _normalize_creation(log, layout, values):
    emitter = "0x" + _discovery_hex(log.get("address"), 20, "log emitter").hex()
    family = layout["family"]
    singleton = family in ("v4", "ekubo")
    parameters = {
        key: value for key, value in values.items()
        if key not in ("pool", "pool_id", "token0", "token1", "pool_count")
    }
    if emitter == _DISCOVERY_RAMSES_LEGACY:
        # This factory shares v2's event but can create stable pools as well.
        parameters["protocol_hint"] = "ramses_legacy"
    pool_address = emitter if singleton else values["pool"]
    pool_key = values["pool_id"] if singleton else pool_address
    return {
        "family": family,
        "address": pool_address,
        "pool_key": pool_key,
        "factory": None if singleton else emitter,
        "tokens": [values["token0"], values["token1"]],
        "parameters": parameters,
        "creation": log,
        "discovery": {
            "method": "global_creation_topic_scan",
            "event_signature": layout["signature"],
            "emitter": emitter,
            "implementation_validated": False,
            "pool_identity_validated": False,
        },
    }




# Pair and discrete-bin adapters.
# All ctx calls are pinned to the chosen block HASH, including token balances.
# Pricing profiles are deployment-specific, not inferred from event signatures.
PAIR_FACTORY_PROFILES = {
    "0x8bceaa40b9acdfaedf85adf4ff01f5ad6517937f": {
        "model": "uniswap_v2", "fee_numerator": 3, "fee_denominator": 1000,
        "deployment_source": "https://developers.uniswap.org/deployments",
        "math_source": "https://github.com/Uniswap/v2-core/blob/master/contracts/UniswapV2Pair.sol",
    },
    "0x02a84c1b3bbd7401a5f7fa98a384ebc70bb5749e": {
        "model": "pancakeswap_v2", "fee_numerator": 25, "fee_denominator": 10000,
        "deployment_source": "https://developer.pancakeswap.finance/contracts/v2/addresses",
        "fee_source": "https://docs.pancakeswap.finance/trade/pancakeswap-exchange/trade",
        "math_source": "https://developer.pancakeswap.finance/sdks/v2-sdk",
    },
    "0xe52abd50ad151ecdf56427effd715e703696a6b1": {
        "model": "sushiswap_v2", "fee_numerator": 3, "fee_denominator": 1000,
        "deployment_source": "https://github.com/sushi-labs/sushi/blob/5082d90dc76a87aaf731e9f3668384869ddf885b/src/evm/config/features/sushiswap-v2.ts",
        "math_source": "https://github.com/sushi-labs/sushi/blob/5082d90dc76a87aaf731e9f3668384869ddf885b/src/evm/pool/sushiswap-v2/sushiswap-v2-pool.ts",
        "documented_init_code_hash": "0xe18a34eb0e04b04f7a0ac29a6e80748dca96319b42c54d679cb821dca90c6303",
    },
    "0x43b2bf9f33036a02fc7a00935571c2a6b0108e66": {
        "model": "ramses_legacy_solidly", "fee_signature": "fee()", "fee_denominator": 1000000,
        "deployment_source": "https://docs.ramses.exchange/pages/contract-addresses",
        "math_source": "https://github.com/RamsesExchange/ramses-v3-contracts/blob/c97cde6b6b782b617f77a1d12f30f066189166cd/contracts/Pair.sol",
    },
}

_PAIR_DLMM_FACTORY = "0xdcd5f77697914e27f56fd263ef82923c8524abac"
_PAIR_DLMM_IMPLEMENTATIONS = {"0x4e857a78bce4fcf41677f21bfaf3e77890d5042b"}
_PAIR_DLMM_SOURCE = "https://github.com/RamsesExchange/ramses-v3-contracts/blob/c97cde6b6b782b617f77a1d12f30f066189166cd/contracts/DLMM/"


def _pair_words(raw, count=None):
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise CaptureError("Malformed ABI response")
    body = raw[2:]
    if len(body) % 64 or (count is not None and len(body) != 64 * count):
        raise CaptureError("Unexpected ABI response length")
    return [int(body[i:i + 64], 16) for i in range(0, len(body), 64)]


def _pair_address(raw):
    word = _pair_words(raw, 1)[0]
    if word >= 1 << 160:
        raise CaptureError("Non-canonical address response")
    return "0x" + format(word, "040x")


def _pair_uint(raw, width=256):
    value = _pair_words(raw, 1)[0]
    if value >= 1 << width:
        raise CaptureError("ABI integer exceeds declared width")
    return value


def _pair_tokens_match(pool, actual):
    expected = [x.lower() for x in pool.get("tokens", [])]
    if expected and actual != expected:
        raise CaptureError("Creation tokens disagree with pinned pool getters")
    if len(set(actual)) != 2 or "0x" + "0" * 40 in actual:
        raise CaptureError("Invalid pair token identities")
    pool["tokens"] = actual


def capture_v2(ctx, pool):
    if pool.get('factory') == _VIRTUALS_FACTORY:
        return capture_virtuals(ctx, pool)
    address = pool["address"].lower()
    unresolved = []
    raw = dict(zip(("token0", "token1", "reserves", "factory"), ctx.calls([
        (address, "token0()", ()), (address, "token1()", ()),
        (address, "getReserves()", ()), (address, "factory()", ()),
    ])))
    tokens = [_pair_address(raw["token0"]), _pair_address(raw["token1"])]
    _pair_tokens_match(pool, tokens)
    factory = _pair_address(raw["factory"])
    if pool.get("factory") and pool["factory"].lower() != factory:
        raise CaptureError("Creation emitter disagrees with pool factory")
    pool["factory"] = factory
    profile = PAIR_FACTORY_PROFILES.get(factory)
    model = profile["model"] if profile else "unclassified_pair"
    reserves = _pair_words(raw["reserves"])
    if len(reserves) not in (2, 3):
        raise CaptureError("Unrecognized pair getReserves() ABI shape")
    # The shared selector does NOT declare return types. Solidly forks can use
    # uint256 reserves/timestamps; only enforce narrow widths for known ABIs.
    reserve_widths = profile.get("reserve_abi_widths", (112, 112, 32)) if profile else None
    if reserve_widths is not None:
        if len(reserves) != len(reserve_widths) or any(value >= 1 << bits for value, bits in zip(reserves, reserve_widths)):
            raise CaptureError("Pair reserves exceed its documented ABI widths")

    # Ramses emits the same PairCreated signature for stable and volatile pools.
    # metadata's decimal values are scales (10**decimals), not exponents.
    if model == "ramses_legacy_solidly":
        raw["metadata"] = ctx.call(address, "metadata()")
        raw["stable"] = ctx.call(address, "stable()")
    elif model in ("uniswap_v2", "pancakeswap_v2", "sushiswap_v2"):
        raw["metadata"] = raw["stable"] = None
    else:
        raw["metadata"] = ctx.try_call(address, "metadata()")
        raw["stable"] = ctx.try_call(address, "stable()")
    stable = None
    scales = None
    if raw["metadata"] is not None:
        meta = _pair_words(raw["metadata"], 7)
        if meta[4] not in (0, 1) or meta[5] >= 1 << 160 or meta[6] >= 1 << 160:
            raise CaptureError("Invalid Solidly metadata")
        if meta[2:4] != reserves[:2] or ["0x" + format(x, "040x") for x in meta[5:7]] != tokens:
            raise CaptureError("Solidly metadata disagrees with pool getters")
        stable, scales = bool(meta[4]), meta[:2]
    if raw["stable"] is not None:
        stable_getter = _pair_uint(raw["stable"], 1) == 1
        if stable is not None and stable != stable_getter:
            raise CaptureError("stable() disagrees with metadata()")
        stable = stable_getter
    created_stable = pool.get("parameters", {}).get("stable")
    if created_stable is not None and stable is not None and bool(created_stable) != stable:
        raise CaptureError("Creation curve flag disagrees with pinned state")
    if stable is not None or pool["family"] == "solidly":
        pool["family"] = "solidly"
        pool.setdefault("parameters", {})["stable"] = stable
    if model in ("uniswap_v2", "pancakeswap_v2", "sushiswap_v2") and stable is not None:
        raise CaptureError("Known constant-product deployment unexpectedly exposes a stable curve")
    if model == "ramses_legacy_solidly" and (stable is None or scales is None):
        raise CaptureError("Ramses stable/decimal-scale state is missing")
    if scales is not None and any(x < 1 or x > 10 ** 77 or str(x).strip("0") != "1" for x in scales):
        raise CaptureError("Solidly decimal scales are not powers of ten")

    fee = None
    if profile:
        if model == "ramses_legacy_solidly":
            member = ctx.call(factory, "getPair(address,address,bool)", (*tokens, stable))
        else:
            member = ctx.call(factory, "getPair(address,address)", tuple(tokens))
        if _pair_address(member) != address:
            raise CaptureError("Pool is absent from documented factory's pinned registry")
        if "fee_signature" in profile:
            raw["fee"] = ctx.call(address, profile["fee_signature"])
            fee_num = _pair_uint(raw["fee"])
        else:
            fee_num = profile["fee_numerator"]
        if not 0 <= fee_num < profile["fee_denominator"]:
            raise CaptureError("Invalid pair fee")
        fee = {"numerator": fee_num, "denominator": profile["fee_denominator"],
               "source": profile.get("fee_signature", "documented_implementation_constant"),
               "rounding": "floor_fee_then_quote_minus_one" if model == "ramses_legacy_solidly" else "scaled_constant_product_invariant"}
    else:
        # These raw values have no assumed denominator or interpretation.
        for name in ("fee", "swapFee", "getFee"):
            raw[name] = ctx.try_call(address, name + "()")
        registry = ([("getPair(address,address,bool)", (*tokens, stable)),
                     ("getPool(address,address,bool)", (*tokens, stable))]
                    if stable is not None else [("getPair(address,address)", tuple(tokens))])
        membership = []
        for signature, args in registry:
            value = ctx.try_call(factory, signature, args)
            raw["factory." + signature] = value
            if value is not None:
                membership.append(_pair_address(value) == address)
        if membership and not any(membership):
            raise CaptureError("Pool is absent from its factory's candidate registries")
        if not any(membership):
            unresolved.append("pair_factory_registry_membership_unverified")
        else:
            pool.setdefault("discovery", {})["pool_identity_validated"] = True
        # Solidly/Velodrome forks keep fees in the factory. ABI compatibility
        # alone does not establish the denominator, rounding or dynamic rules.
        # https://github.com/velodrome-finance/contracts/blob/main/contracts/interfaces/factories/IPoolFactory.sol
        # GIGA ABI: https://sourcify.dev/server/v2/contract/4663/0x6fdf38f92ead1adfc04b73aaa947ab254f6c0916?fields=abi
        if stable is not None:
            for signature, args in (("getFee(address,bool)", (address, stable)),
                                    ("getFee(bool)", (stable,)),
                                    ("pairFee(address)", (address,)), ("FEE_DENOM()", ())):
                raw["factory." + signature] = ctx.try_call(factory, signature, args)
        unresolved.append("unverified_pair_pricing_model_and_fee_units")
    balances_raw = ctx.calls([(token, "balanceOf(address)", (address,)) for token in tokens])
    balances = [_pair_uint(x) for x in balances_raw]
    state = {
        "model": model, "curve": ("xy_x2_plus_y2" if stable else "constant_product") if profile else "unverified",
        "reserves": reserves[:2], "balances": balances, "last_update_timestamp": reserves[2] if len(reserves) > 2 else None,
        "reserve_abi_widths": reserve_widths,
        "stable": stable, "decimal_scales": scales, "fee": fee,
        "balances_match_reserves": balances == reserves[:2],
        "pool_code_hash": None, "factory_code_hash": ctx.codehash(factory),
        "pricing_model_source": profile,
        "runtime_independently_matched_to_source": False,
        "raw_calls": raw,
    }
    # Quote inputs are complete even when there are donations; executable amounts
    # must use the captured balances and matching invariant, not blindly reserves.
    if model == "ramses_legacy_solidly":
        state["quote_rounding"] = "Pair.getAmountOut subtracts floor(input*fee/1e6), then output-1; underflow reverts"
    return {"state": state,
            "coverage": {"complete": not unresolved, "unresolved": unresolved, "scope": "local_swap_quote",
                         "assumptions": (["documented_factory_profile"] if profile else [])
                                        + ["ordinary_erc20_transfers"]},
            "dependencies": [], "activity_dependencies": [factory] + tokens}


_VIRTUALS_FACTORY = '0xfc2e4da3edb2e18100473339c763705d263d20a9'
_VIRTUALS_IMPLEMENTATION = '0x38b1a526f25b40bf7bb2a8c40957ae3598c0356f'
_VIRTUALS_ROUTER = '0xca6395246b4382ba70f886526dd9a9de984f6081'
_VIRTUALS_ROUTER_IMPLEMENTATION = '0x09256b9d607c53fd946681f7c5a7a4381ba285a1'
_VIRTUALS_SAMPLE = '0x50330ed84933216eaf8da2f9897893c74523b8b2'
_VIRTUALS_PAIR_HASH = '0x904eca0b15cc256a827bf4e34e238e68a6a0d29a60c7e6793e22a29c853b7e49'
_VIRTUALS_HASHES = {
    _VIRTUALS_FACTORY: '0x16ebf9510327b2d75768b2cabf66c7cf784ee332e17bb00bdf899e1f3bd84dac',
    _VIRTUALS_IMPLEMENTATION: '0x4f985d52f44a1db35605bea402ce9c7f2ea3caab18a0df013217ee5175426488',
    _VIRTUALS_ROUTER: '0x871c286c1a4c35895a1e8dfc1d79c5f75300b8a301dc0ad2d785ba06c73ae32e',
    _VIRTUALS_ROUTER_IMPLEMENTATION: '0x4b7fa8a9712579e8fc4a885bca9de1ad9bdf0921a123b51468f0620bb6258a24',
}
_VIRTUALS_IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc'
_VIRTUALS_FACTORY_DEPLOYMENT = {
    'number': 191671, 'hash': '0x0be67a5d998d28532eb9ec78b711d1cab0e28775ba440dddaad95b49ee979ec6',
    'transaction': '0x17613f2b299ab277f9599ed4326d706dcb79b4af39e1fb8d4dad28148e51895f',
    'implementation': _VIRTUALS_IMPLEMENTATION,
}
_VIRTUALS_ROUTER_UPGRADES = (
    {'number': 191678, 'hash': '0xb5643c91eb32f37c4cbab1a777414119b9921443794514d02979607fc41d5a50',
     'transaction': '0x9bfd18c840af0e4afab7f4f1993314f92981411b1ca6dbf50b5594e571772a42',
     'implementation': '0x2339d99bcf6e9f4118abec2a79afb0697bee9d7d'},
    {'number': 3455895, 'hash': '0x604584c4313028a4d27251ea0f28b4e79667f08a0e1515014ae95cc358b8f04b',
     'transaction': '0xca948f99076456bb2ba465d6985c5c20b6816e8ac28345336a85dbb520a79a69',
     'implementation': _VIRTUALS_ROUTER_IMPLEMENTATION},
)
_VIRTUALS_SAMPLE_CREATION = {
    'number': 220679, 'hash': '0x538dcd59510e75f5824e7655bf87feeb475a4dd4f9259fe2d62dfd23d76cfbb8',
    'tokens': ('0xad4356ab0b61f9c5d6df546b776abef86eaa784a',
               '0xc6911796042b15d7fa4f6cde69e245ddcd3d9c31'),
}
# Independently reviewed runtime branches: these are single SLOAD getters,
# returning slots 9, 8 and 10 respectively. Their economic meaning is unknown.
_VIRTUALS_EXTENSION_GETTERS = {'0xab54e3b8': '9', '0x78e97925': '8', '0x70e6e182': '10'}
_VIRTUALS_PAIR_GETTERS = ('tokenA()', 'tokenB()', 'router()', 'getReserves()', 'kLast()',
                          *_VIRTUALS_EXTENSION_GETTERS)
_VIRTUALS_LOCK = threading.Lock()


def _virtuals_hash(code):
    if not _is_hex(code):
        raise CaptureError('Malformed Virtuals runtime response')
    return '0x' + keccak256(bytes.fromhex(code[2:])).hex()


def _virtuals_profile(ctx):
    """Authenticate getter ABI and deployment lineage, without certifying math.

    The factory's reviewed mapping getter and embedded CREATE initcode authorize
    membership and the nonproxy pair template. The template has no DELEGATECALL,
    CALLCODE, CREATE, CREATE2 or SELFDESTRUCT, so it cannot replace its code.
    Complete factory upgrade history connects deployment to N. Router upgrades
    are retained explicitly; only its reviewed CURRENT storage getters are used.
    """
    with _VIRTUALS_LOCK:
        if hasattr(ctx, '_virtuals_proof'):
            return ctx._virtuals_proof
        proof = {'verified': False, 'block_hash': ctx.block_hash,
                 'unresolved': 'runtime_and_lineage_verification_not_completed',
                 'basis': 'independent_runtime_getter_and_deployment_lineage_review',
                 'solidity_source_verified': False, 'pricing_math_verified': False,
                 'runtime_hashes': dict(_VIRTUALS_HASHES), 'pair_runtime_hash': _VIRTUALS_PAIR_HASH,
                 'sources': ['https://github.com/Virtual-Protocol/protocol-contracts/blob/main/contracts/fun/'
                             + name + '.sol' for name in ('FPair', 'FFactory', 'FRouter')],
                 'assumptions': ['complete_canonical_proxy_upgrade_event_history',
                                 'standard_evm_contract_code_and_storage_semantics']}
        ctx._virtuals_proof = proof
        if ctx.block_number < _VIRTUALS_ROUTER_UPGRADES[-1]['number']:
            proof['unresolved'] = 'snapshot_precedes_reviewed_router_implementation'
            return proof
        if any(ctx.codehash(a) != digest for a, digest in _VIRTUALS_HASHES.items()):
            proof['unresolved'] = 'current_factory_or_router_runtime_hash_mismatch'
            return proof
        for proxy, implementation in ((_VIRTUALS_FACTORY, _VIRTUALS_IMPLEMENTATION),
                                      (_VIRTUALS_ROUTER, _VIRTUALS_ROUTER_IMPLEMENTATION)):
            if _pair_address(ctx.raw('eth_getStorageAt', [proxy, _VIRTUALS_IMPL_SLOT, ctx.block_ref])) != implementation:
                proof['unresolved'] = 'current_proxy_implementation_mismatch'
                return proof
        topic = '0x' + keccak256(b'Upgraded(address)').hex()
        for proxy, expected, field in (
                (_VIRTUALS_FACTORY, (_VIRTUALS_FACTORY_DEPLOYMENT,), 'factory_upgrade_events'),
                (_VIRTUALS_ROUTER, _VIRTUALS_ROUTER_UPGRADES, 'router_upgrade_events')):
            logs = list(ctx.get_logs({'address': proxy, 'topics': [topic]}, 0, ctx.block_number))
            proof[field] = logs
            if len(logs) != len(expected) or any(
                    int(log['blockNumber'], 16) != event['number']
                    or log['blockHash'] != event['hash'] or log['transactionHash'] != event['transaction']
                    or log['data'] != '0x' or log['topics'] != [topic, '0x' + bytes(12).hex() + event['implementation'][2:]]
                    for log, event in zip(logs, expected)):
                proof['unresolved'] = field + '_differ_from_reviewed_lineage'
                return proof
        # Recheck the proxy and implementation when the reviewed implementation
        # became effective, and the first sample pair at its creation block.
        jobs, checks = [], []
        for proxy, implementation, event in (
                (_VIRTUALS_FACTORY, _VIRTUALS_IMPLEMENTATION, _VIRTUALS_FACTORY_DEPLOYMENT),
                (_VIRTUALS_ROUTER, _VIRTUALS_ROUTER_IMPLEMENTATION, _VIRTUALS_ROUTER_UPGRADES[-1])):
            ref = {'blockHash': event['hash'], 'requireCanonical': True}
            for address in (proxy, implementation):
                jobs.append(('eth_getCode', [address, ref]))
                checks.append(('hash', _VIRTUALS_HASHES[address]))
            jobs.append(('eth_getStorageAt', [proxy, _VIRTUALS_IMPL_SLOT, ref]))
            checks.append(('address', implementation))
        ref = {'blockHash': _VIRTUALS_SAMPLE_CREATION['hash'], 'requireCanonical': True}
        jobs.extend([('eth_getCode', [_VIRTUALS_SAMPLE, ref]),
                     ('eth_call', [{'to': _VIRTUALS_FACTORY, 'data': encode_call('getPair(address,address)',
                                   _VIRTUALS_SAMPLE_CREATION['tokens'])}, ref])])
        checks.extend([('hash', _VIRTUALS_PAIR_HASH), ('address', _VIRTUALS_SAMPLE)])
        for raw, (kind, wanted) in zip(ctx.rpc.batch(jobs), checks):
            if (_virtuals_hash(raw) if kind == 'hash' else _pair_address(raw)) != wanted:
                proof['unresolved'] = 'deployment_runtime_pointer_or_pair_membership_mismatch'
                return proof
        pair = bytes.fromhex(ctx.code(_VIRTUALS_SAMPLE)[2:])
        implementation = bytes.fromhex(ctx.code(_VIRTUALS_IMPLEMENTATION)[2:])
        if _virtuals_hash('0x' + pair.hex()) != _VIRTUALS_PAIR_HASH or implementation.find(pair) != 4257:
            proof['unresolved'] = 'factory_embedded_pair_runtime_does_not_match_deployment'
            return proof
        position = 0
        while position < len(pair):
            opcode = pair[position]
            if opcode in (0xf0, 0xf2, 0xf4, 0xf5, 0xff):
                proof['unresolved'] = 'pair_runtime_has_unreviewed_code_replacement_path'
                return proof
            position += 1 + (opcode - 0x5f if 0x60 <= opcode <= 0x7f else 0)
        proof.update(verified=True, factory_deployment=dict(_VIRTUALS_FACTORY_DEPLOYMENT),
                     router_implementation_effective_at=dict(_VIRTUALS_ROUTER_UPGRADES[-1]),
                     sample_pair_creation=dict(_VIRTUALS_SAMPLE_CREATION),
                     factory_pair_initcode_offset=3883, factory_pair_initcode_size=3557,
                     embedded_pair_runtime_offset=4257, pair_code_replacement_opcodes_absent=True,
                     source_reference_is_not_deployed_source=True)
        proof.pop('unresolved', None)
        return proof


def _virtuals_prefetch(ctx, pools):
    candidates = [p for p in pools if p.get('family') == 'v2'
                  and p.get('factory') == _VIRTUALS_FACTORY and not p.get('discovery_error')]
    if not candidates:
        return
    proof = _virtuals_profile(ctx)
    if not proof['verified']:
        for pool in candidates:
            pool['discovery_error'] = 'Virtuals authentication failed: ' + proof['unresolved']
        return
    unauthenticated = [p for p in candidates if p.get('_virtuals_authenticated_at') != ctx.block_hash]
    # Runtime requests use ordinary RPC batching, not arbitrary helper code.
    codes = ctx.rpc.batch([('eth_getCode', [p['address'], ctx.block_ref]) for p in unauthenticated])
    for pool, code in zip(unauthenticated, codes):
        if _virtuals_hash(code) != _VIRTUALS_PAIR_HASH:
            pool['discovery_error'] = 'Virtuals pair runtime differs from authenticated factory template'
    candidates = [p for p in candidates if not p.get('discovery_error')]
    membership = [(_VIRTUALS_FACTORY, 'getPair(address,address)', tuple(p.get('tokens', [])))
                  for p in candidates if len(p.get('tokens', [])) == 2]
    if len(membership) != len(candidates):
        raise CaptureError('Virtuals discovery is missing two ordered creation tokens')
    _prefetch_cache(ctx, membership, allow_failure=True)
    values = ctx.calls(membership, allow_failure=True)
    for pool, raw in zip(candidates, values):
        if raw != '0x' + bytes(12).hex() + pool['address'][2:]:
            pool['discovery_error'] = 'Virtuals pair is absent from the pinned factory registry'
        else:
            pool['_virtuals_authenticated_at'] = ctx.block_hash
    candidates = [p for p in candidates if not p.get('discovery_error')]
    if not candidates:
        return
    # Only the exact authenticated runtimes' reviewed caller-independent getter
    # branches are authorized. Prices/quotes and router mutators are not batched.
    jobs = [(_VIRTUALS_FACTORY, s, ()) for s in ('buyTax()', 'sellTax()', 'taxVault()', 'router()')]
    jobs.extend((_VIRTUALS_ROUTER, s, ()) for s in ('factory()', 'assetToken()'))
    for pool in candidates:
        jobs.extend((pool['address'], s, ()) for s in _VIRTUALS_PAIR_GETTERS)
        jobs.extend((token, 'balanceOf(address)', (pool['address'],)) for token in pool['tokens'])
    _prefetch_cache(ctx, jobs, allow_failure=True)


def capture_virtuals(ctx, pool):
    """Capture the real Virtuals-style venue; do not treat it as Uniswap V2."""
    if not _virtuals_profile(ctx)['verified']:
        raise CaptureError('Virtuals factory and router profile is unauthenticated')
    if pool.get('_virtuals_authenticated_at') != ctx.block_hash:
        _virtuals_prefetch(ctx, [pool])
    if pool.get('discovery_error'):
        raise CaptureError(pool['discovery_error'])
    address = pool['address'].lower()
    raw = dict(zip(_VIRTUALS_PAIR_GETTERS, ctx.calls([(address, s, ()) for s in _VIRTUALS_PAIR_GETTERS])))
    tokens = [_pair_address(raw['tokenA()']), _pair_address(raw['tokenB()'])]
    _pair_tokens_match(pool, tokens)  # TokenA/B order is not a sorted V2 order.
    router = _pair_address(raw['router()'])
    if router != _VIRTUALS_ROUTER:
        raise CaptureError('Virtuals pair router differs from the authenticated router profile')
    factory_getters = ('buyTax()', 'sellTax()', 'taxVault()', 'router()')
    factory_raw = dict(zip(factory_getters, ctx.calls([(_VIRTUALS_FACTORY, s, ()) for s in factory_getters])))
    router_getters = ('factory()', 'assetToken()')
    router_raw = dict(zip(router_getters, ctx.calls([(router, s, ()) for s in router_getters])))
    if (_pair_address(router_raw['factory()']) != _VIRTUALS_FACTORY
            or _pair_address(factory_raw['router()']) != router):
        raise CaptureError('Virtuals router and factory identities disagree')
    reserves = _pair_words(raw['getReserves()'], 2)
    balances = [_pair_uint(value) for value in ctx.calls([(token, 'balanceOf(address)', (address,)) for token in tokens])]
    unresolved = ['unverified_deployed_virtuals_router_pricing_rounding_and_tax_units',
                  'unverified_virtuals_time_gates_and_router_executor_token_behavior']
    if _pair_address(router_raw['assetToken()']) != tokens[1]:
        unresolved.append('router_asset_token_differs_from_pair_tokenB')
    state = {'model': 'virtuals_router_controlled_pair_unverified', 'curve': 'unverified',
             'reserves': reserves, 'balances': balances, 'k_last': _pair_uint(raw['kLast()']),
             'token_order': 'tokenA_tokenB', 'balances_match_reserves': balances == reserves,
             'fee': {'buy_tax_raw': _pair_uint(factory_raw['buyTax()']),
                     'sell_tax_raw': _pair_uint(factory_raw['sellTax()']),
                     'tax_vault': _pair_address(factory_raw['taxVault()']),
                     'denominator': None, 'units_verified': False},
             'pool_code_hash': _VIRTUALS_PAIR_HASH, 'factory_code_hash': _VIRTUALS_HASHES[_VIRTUALS_FACTORY],
             'runtime_independently_matched_to_source': False, 'local_simulation_supported': False,
             'extension_state': {'router': router, 'router_implementation': _VIRTUALS_ROUTER_IMPLEMENTATION,
                 'router_runtime_hash': _VIRTUALS_HASHES[router],
                 'router_implementation_runtime_hash': _VIRTUALS_HASHES[_VIRTUALS_ROUTER_IMPLEMENTATION],
                 'router_asset_token': _pair_address(router_raw['assetToken()']),
                 'unidentified_storage_getters': {selector: {'storage_slot': slot, 'value': _pair_uint(raw[selector])}
                                                for selector, slot in _VIRTUALS_EXTENSION_GETTERS.items()},
                 'source_semantics_verified': False},
             'authentication': {'block_hash': ctx.block_hash, 'membership': 'getPair(address,address)',
                 'deployment_lineage': 'unchanged_factory_embedded_nonproxy_pair_runtime',
                 'factory_profile_verified': True},
             'raw_calls': {'pair': raw, 'factory': factory_raw, 'router': router_raw}}
    return {'state': state, 'implementation': {'runtime_code_hash': _VIRTUALS_PAIR_HASH,
                'runtime_independently_matched_to_source': False,
                'runtime_getter_abi_authenticated': True, 'deployment_lineage_authenticated': True},
            'implementation_profile': {'protocol': 'virtuals_style',
                'model': state['model'], 'pricing_math_verified': False,
                'runtime_getters_verified': True, 'pair_runtime_hash': _VIRTUALS_PAIR_HASH},
            'coverage': {'complete': False, 'scope': 'local_swap_quote', 'unresolved': unresolved,
                         'assumptions': ['authenticated_runtime_storage_getters', 'ordinary_erc20_balance_getters']},
            'dependencies': [], 'activity_dependencies': [_VIRTUALS_FACTORY, router,
                _VIRTUALS_IMPLEMENTATION, _VIRTUALS_ROUTER_IMPLEMENTATION,
                _pair_address(factory_raw['taxVault()']), *tokens]}


def _pair_dlmm_bin_ids(next_id, active_id):
    """Traverse all bin IDs, never use an arbitrary price neighborhood.

    Ramses TreeMath (not its reversed getNextNonEmptyBin doc comment):
      True: strictly smaller ID, MAX_UINT24 means exhausted.
      False: strictly larger ID, zero means exhausted.
    Endpoint bins are read separately by the caller, so no reserved ID is lost.
    """
    if not 0 <= active_id <= 0xffffff:
        raise CaptureError("Invalid active bin ID")
    ids = {active_id, 0, 0xffffff}
    for swap_for_y in (True, False):
        cursor = active_id
        terminal = 0xffffff if swap_for_y else 0
        while True:
            value = next_id(swap_for_y, cursor)
            if not 0 <= value <= 0xffffff:
                raise CaptureError("Bin traversal returned an invalid uint24")
            if value == terminal:
                break
            if (swap_for_y and value >= cursor) or (not swap_for_y and value <= cursor):
                raise CaptureError("Non-monotonic/cyclic DLMM bin traversal")
            ids.add(value)
            cursor = value
    return sorted(ids)


def capture_dlmm(ctx, pool):
    address = pool["address"].lower()
    signatures = {
        "token0": "getTokenX()", "token1": "getTokenY()", "factory": "getFactory()",
        "implementation": "implementation()", "bin_step": "getBinStep()",
        "active_id": "getActiveId()", "reserves": "getReserves()", "protocol_fees": "getProtocolFees()",
        "static_fees": "getStaticFeeParameters()", "variable_fees": "getVariableFeeParameters()",
        "hooks": "getLBHooksParameters()", "oracle": "getOracleParameters()",
    }
    raw = dict(zip(signatures, ctx.calls([(address, sig, ()) for sig in signatures.values()])))
    tokens = [_pair_address(raw["token0"]), _pair_address(raw["token1"])]
    _pair_tokens_match(pool, tokens)
    factory = _pair_address(raw["factory"])
    if pool.get("factory") and pool["factory"].lower() != factory:
        raise CaptureError("DLMM factory mismatch")
    pool["factory"] = factory
    implementation = _pair_address(raw["implementation"])
    bin_step = _pair_uint(raw["bin_step"], 16)
    active_id = _pair_uint(raw["active_id"], 24)
    if bin_step == 0:
        raise CaptureError("Zero DLMM bin step")
    old_step = pool.setdefault("parameters", {}).get("bin_step")
    if old_step is not None and int(old_step) != bin_step:
        raise CaptureError("DLMM creation bin step mismatch")
    pool["parameters"]["bin_step"] = bin_step
    static = _pair_words(raw["static_fees"], 7)
    variable = _pair_words(raw["variable_fees"], 4)
    oracle = _pair_words(raw["oracle"], 5)
    reserves = _pair_words(raw["reserves"], 2)
    protocol_fees = _pair_words(raw["protocol_fees"], 2)
    for values, widths in ((static, (16, 16, 16, 16, 24, 16, 24)),
                           (variable, (24, 24, 24, 40)), (oracle, (8, 16, 16, 40, 40)),
                           (reserves, (128, 128)), (protocol_fees, (128, 128))):
        if any(x >= 1 << width for x, width in zip(values, widths)):
            raise CaptureError("DLMM returned non-canonical parameter widths")
    ids = _pair_dlmm_bin_ids(lambda direction, ident: _pair_uint(
        ctx.call(address, "getNextNonEmptyBin(bool,uint24)", (direction, ident)), 24), active_id)
    bin_raw = ctx.calls([(address, "getBin(uint24)", (ident,)) for ident in ids])
    bins = []
    for ident, encoded in zip(ids, bin_raw):
        amounts = _pair_words(encoded, 2)
        if any(x >= 1 << 128 for x in amounts):
            raise CaptureError("Invalid bin reserve width")
        if any(amounts):
            bins.append({"id": ident, "reserves": amounts})
        elif ident not in (active_id, 0, 0xffffff):
            raise CaptureError("Non-empty bin iterator returned an empty bin")
    if [sum(b["reserves"][i] for b in bins) for i in (0, 1)] != reserves:
        raise CaptureError("Sum of all bin reserves differs from getReserves(): incomplete/incompatible state")
    # Native Q128 prices remove ambiguity about floating-point exponentiation.
    prices = ctx.calls([(address, "getPriceFromId(uint24)", (b["id"],)) for b in bins]) if bins else []
    for item, encoded in zip(bins, prices):
        item["price_q128"] = _pair_uint(encoded)
    hook_word = _pair_uint(raw["hooks"])
    hook = "0x" + format(hook_word & ((1 << 160) - 1), "040x")
    hook_names = ("before_swap", "after_swap", "before_flash_loan", "after_flash_loan", "before_mint", "after_mint",
                  "before_burn", "after_burn", "before_transfer", "after_transfer")
    hook_flags = {name: bool(hook_word & (1 << (160 + index))) for index, name in enumerate(hook_names)}
    unresolved, dependencies = [], []
    if factory != _PAIR_DLMM_FACTORY or implementation not in _PAIR_DLMM_IMPLEMENTATIONS:
        unresolved.append("unverified_dlmm_deployment_or_implementation_version")
    elif _pair_uint(ctx.call(factory, "isPool(address)", (address,)), 1) != 1:
        raise CaptureError("DLMM is absent from documented factory registry")
    if hook_word >> 170:
        unresolved.append("unknown_dlmm_hook_flag_bits")
    if hook != "0x" + "0" * 40:
        dependencies.append({"kind": "dlmm_hook", "address": hook, "code": ctx.code(hook),
                             "code_hash": ctx.codehash(hook), "state_complete": False})
    if hook_flags["before_swap"] or hook_flags["after_swap"]:
        unresolved.append("swap_hook_requires_dedicated_state_dependency_adapter")
    balance_raw = ctx.calls([(token, "balanceOf(address)", (address,)) for token in tokens])
    balances = [_pair_uint(x) for x in balance_raw]
    state = {
        "model": "ramses_dlmm", "token_order": "tokenX_tokenY", "active_id": active_id, "bin_step": bin_step,
        "block_timestamp": ctx.block_timestamp, "bins": bins, "bins_complete": True,
        "reserves": reserves, "balances": balances, "protocol_fees": protocol_fees,
        "static_fees": dict(zip(("base_factor", "filter_period", "decay_period", "reduction_factor",
                                 "variable_fee_control", "protocol_share", "max_volatility_accumulator"), static)),
        "variable_fees": dict(zip(("volatility_accumulator", "volatility_reference", "id_reference", "time_of_last_update"), variable)),
        "fee_precision": 10 ** 18,
        "oracle": dict(zip(("sample_lifetime", "size", "active_size", "last_updated", "first_timestamp"), oracle)),
        "oracle_ring_buffer_captured": False,
        "oracle_scope": "Unhooked getSwapOut reads parameters and bins, not oracle history",
        "hooks": {"raw": raw["hooks"], "address": hook, "flags": hook_flags},
        "implementation": implementation, "implementation_code_hash": ctx.codehash(implementation),
        "pool_code_hash": ctx.codehash(address), "math_source": _PAIR_DLMM_SOURCE + "DLMMPool.sol",
        "runtime_independently_matched_to_source": False,
        "raw_calls": raw,
    }
    return {"state": state,
            "coverage": {"complete": not unresolved, "unresolved": unresolved, "scope": "local_swap_quote",
                         "assumptions": ["documented_factory_and_implementation", "ordinary_erc20_transfers"]},
            "dependencies": dependencies, "activity_dependencies": [factory] + tokens + ([hook] if int(hook, 16) else [])}


# Concentrated-liquidity capture adapters.
# All ctx calls use the same EIP-1898 block reference; failures are never zeros.
CL_SOURCES = [
    "https://github.com/Uniswap/v3-core/blob/main/contracts/interfaces/pool/IUniswapV3PoolState.sol",
    "https://github.com/Uniswap/v3-core/blob/main/contracts/libraries/TickMath.sol",
    "https://github.com/Uniswap/v4-periphery/blob/main/src/lens/StateView.sol",
    "https://github.com/Uniswap/v4-core/blob/main/src/libraries/Hooks.sol",
    "https://github.com/Uniswap/v4-core/blob/main/src/libraries/ProtocolFeeLibrary.sol",
    "https://github.com/velodrome-finance/slipstream/blob/main/contracts/core/interfaces/pool/ICLPoolState.sol",
    "https://github.com/velodrome-finance/slipstream/blob/main/contracts/core/CLFactory.sol",
    "https://github.com/pancakeswap/pancake-v3-contracts/blob/main/projects/v3-core/contracts/interfaces/pool/IPancakeV3PoolState.sol",
    "https://developers.uniswap.org/docs/protocols/v4/deployments",
]
CL_MIN_TICK = -887272
CL_MAX_TICK = 887272
CL_MIN_SQRT_PRICE = 4295128739
CL_MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342
CL_ZERO_ADDRESS = "0x" + "00" * 20
CL_STATE_VIEWS = {
    "0x8366a39cc670b4001a1121b8f6a443a643e40951":
        "0xf3334192d15450cdd385c8b70e03f9a6bd9e673b",
}
_CL_VERIFIED_STATE_VIEWS = set()


def cl_words(raw, expected=None):
    if not isinstance(raw, str) or not raw.startswith("0x") or len(raw) < 66:
        raise CaptureError("Empty or malformed ABI return data")
    if (len(raw) - 2) % 64:
        raise CaptureError("ABI return data is not a whole number of words")
    try:
        words = [int(raw[i:i + 64], 16) for i in range(2, len(raw), 64)]
    except ValueError as exc:
        raise CaptureError("Invalid hex in ABI return data") from exc
    if expected is not None and len(words) != expected:
        raise CaptureError(f"Expected {expected} ABI words, received {len(words)}")
    return words


def cl_uint(word, bits=256):
    if word < 0 or word >= 1 << bits:
        raise CaptureError(f"ABI uint{bits} is out of range")
    return word


def cl_int(word, bits):
    value = word if word < 1 << 255 else word - (1 << 256)
    if not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
        raise CaptureError(f"ABI int{bits} lacks valid sign extension")
    return value


def cl_bool(word):
    if word not in (0, 1):
        raise CaptureError("Invalid ABI boolean")
    return bool(word)


def cl_address(word):
    return "0x" + format(cl_uint(word, 160), "040x")


def cl_bitmap_bounds(spacing):
    if not 0 < spacing <= 32767:
        raise CaptureError(f"Unsupported or invalid CL tick spacing {spacing}")
    # Only multiples of spacing inside the full TickMath domain are usable.
    minimum_compressed = -((-CL_MIN_TICK) // spacing)
    maximum_compressed = CL_MAX_TICK // spacing
    return minimum_compressed >> 8, maximum_compressed >> 8


# https://github.com/Uniswap/v3-core/blob/main/contracts/UniswapV3Pool.sol
# https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol
# Uses the existing activity ABI decoder; ctx.get_logs is the complete Envio iterator.
_TICK_HISTORY_SIGNATURES = (
    "Mint(address,address,int24,int24,uint128,uint256,uint256)",
    "Burn(address,int24,int24,uint128,uint256,uint256)",
    "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)",
    "Mint(address,address,uint256,int24,int24,uint128,uint256,uint256)",
)


def _tick_history_apply(entry, lower, upper, delta):
    spacing = entry["spacing"]
    if not (CL_MIN_TICK <= lower < upper <= CL_MAX_TICK) or lower % spacing or upper % spacing:
        raise CaptureError("Liquidity history has invalid or misaligned tick endpoints")
    for tick, net_delta in ((lower, delta), (upper, -delta)):
        gross, net = entry["ticks"].get(tick, (0, 0))
        gross, net = gross + delta, net + net_delta
        if not 0 <= gross < 1 << 128 or not -(1 << 127) <= net < 1 << 127 or abs(net) > gross:
            raise CaptureError("Liquidity history has invalid tick gross/net balance")
        entry["ticks"][tick] = (gross, net)
        entry["words"].add((tick // spacing) >> 8)


def authenticate_cl_pools(ctx, pools):
    """Authenticate identities against documented deployments, not arbitrary ABI matches."""
    pools = list(pools.values() if isinstance(pools, dict) else pools)
    jobs, claims, v4_groups = [], [], {}
    for pool in pools:
        if pool.get("family") not in ("v3", "v4"):
            continue
        pool["authenticated"] = False
        if pool.get("discovery_error"):
            continue
        try:
            parameters = pool["parameters"]
            spacing = int(parameters["tick_spacing"])
            cl_bitmap_bounds(spacing)
            address = "0x" + _activity_hex(pool["address"], 20).hex()
            tokens = ["0x" + _activity_hex(token, 20).hex() for token in pool["tokens"]]
            if len(tokens) != 2 or int(tokens[0], 16) >= int(tokens[1], 16):
                raise CaptureError("Invalid token order for canonical CL pool")
            fee = int(parameters["configured_fee"])
            if pool["family"] == "v3":
                factory = str(pool.get("factory", "")).lower()
                if cl_factory_profile(pool) is None:
                    continue
                if not 0 <= fee < 1_000_000 or tokens[0] == CL_ZERO_ADDRESS:
                    raise CaptureError("Invalid canonical V3 fee or token address")
                if factory == RAMSES_V3_FACTORY:
                    ramses_verify_factory(ctx)
                jobs.append(cl_membership_job(pool))
                claims.append((pool, address, {"method": "documented_factory_registry_membership",
                                               "factory": factory,
                                               "registry_key": "tick_spacing" if factory == RAMSES_V3_FACTORY else "configured_fee"}))
            else:
                view = CL_STATE_VIEWS.get(address)
                configured_view = parameters.get("state_view")
                if not view or (configured_view and configured_view.lower() != view.lower()):
                    continue
                if fee != 0x800000 and not 0 <= fee <= 1_000_000:
                    raise CaptureError("Invalid canonical V4 configured fee")
                hooks = "0x" + _activity_hex(parameters.get("hooks", CL_ZERO_ADDRESS), 20).hex()
                pool_id = "0x" + _activity_hex(pool["pool_key"], 32).hex()
                encoded = abi_encode(["address", "address", "uint24", "int24", "address"],
                                     [*tokens, fee, spacing, hooks])
                if "0x" + keccak256(encoded).hex() != pool_id:
                    raise CaptureError("V4 PoolId differs from the complete creation PoolKey")
                v4_groups.setdefault((address, view.lower()), []).append(pool)
        except (CaptureError, ValueError, TypeError, KeyError, AttributeError) as exc:
            pool["discovery_error"] = "CL authentication failed: " + str(exc)
    for (manager, view), members in v4_groups.items():
        jobs.append((view, "poolManager()", ()))
        claims.append((members, manager, {"method": "documented_manager_stateview_and_poolkey",
                                          "manager": manager, "state_view": view}))
    last_progress = time.monotonic()
    for offset in range(0, len(jobs), 512):
        chunk = jobs[offset:offset + 512]
        _prefetch_cache(ctx, chunk, allow_failure=True)
        results = ctx.calls(chunk, allow_failure=True)
        if len(results) != len(chunk):
            raise CaptureError("Missing CL authentication batch results")
        for job, (claim, expected, evidence), raw in zip(chunk, claims[offset:offset + 512], results):
            members = claim if isinstance(claim, list) else [claim]
            key = (job[0].lower(), job[1], tuple(job[2]))
            ctx._call_cache.pop(key, None)
            try:
                if raw is None or cl_address(cl_words(raw, 1)[0]) != expected:
                    raise CaptureError("CL documented registry or StateView identity mismatch")
            except CaptureError as exc:
                for pool in members:
                    pool["discovery_error"] = "CL authentication failed: " + str(exc)
                continue
            if isinstance(claim, list):
                _CL_VERIFIED_STATE_VIEWS.add((ctx.block_hash, expected, evidence["state_view"]))
            for pool in members:
                pool["authenticated"] = True
                pool["_authentication_calls"] = {key: raw}
                pool["authentication"] = dict(evidence, block_hash=ctx.block_hash,
                                              runtime_independently_matched_to_source=False)
                pool.setdefault("discovery", {})["pool_identity_validated"] = True
        if time.monotonic() - last_progress > 20 or offset + len(chunk) == len(jobs):
            say(f"CL authentication {offset + len(chunk):,}/{len(jobs):,} registry checks")
            last_progress = time.monotonic()
    return sum(pool.get("authenticated") is True for pool in pools)


def tick_history_pool_summary(ctx, pool):
    """History-only gross totals are conditional on complete canonical provider history."""
    if pool.get("authenticated") is not True or pool.get("family") not in ("v3", "v4"):
        return None
    parameters = pool.get("parameters", {})
    address, prefix = pool["address"].lower(), ()
    may_filter_empty = True
    if pool["family"] == "v4":
        address = CL_STATE_VIEWS.get(address)
        if not address:
            return None
        prefix = (pool["pool_key"].lower(),)
        may_filter_empty = parameters.get("hooks", CL_ZERO_ADDRESS).lower() == CL_ZERO_ADDRESS
    entry = tick_history_entry(ctx, address, prefix, int(parameters["tick_spacing"]))
    if entry is None:
        return None
    gross = sum(balance[0] for balance in entry["ticks"].values())
    return {"gross_liquidity_endpoint_sum": gross,
            "initialized_tick_count": sum(balance[0] > 0 for balance in entry["ticks"].values()),
            "zero_position_liquidity": gross == 0, "may_filter_empty": may_filter_empty,
            "verified_against_end_block_state": False, "evidence": dict(entry["evidence"])}


def tick_history_checkpoint(ctx, histories, *, write=False, updates=None,
                            next_block=None, processed=0):
    """Commit tick deltas at page boundaries in the future tokens file.

    Replay only the checksummed durable prefix. A torn page is discarded;
    corruption of a committed page, or a different target/pool set, is fatal.
    Incomplete history never authorizes sparse bitmap reads.
    """
    path = getattr(ctx, 'tick_progress_path', None)
    if path is None:
        return False
    path = Path(path)
    if write:
        digest = ctx._tick_checkpoint_digest
        with path.open('ab') as stream:
            for key, changed in (updates or {}).items():
                entry = histories[key]
                _write_line(stream, dict(record_type='tick_delta', address=key[0], prefix=key[1],
                    ticks=[[tick, *entry['ticks'][tick]] for tick in sorted(changed)],
                    words=sorted({(tick // entry['spacing']) >> 8 for tick in changed}),
                    event_count=entry['event_count']), digest)
            if next_block is not None:
                if not ctx._tick_resume_block <= next_block <= ctx.block_number + 1:
                    raise CaptureError('Invalid liquidity checkpoint cursor')
                _write_line(stream, dict(record_type='cursor', next_block=next_block,
                    processed_logs=processed, sha256_before_cursor=digest.hexdigest()), digest)
                ctx._tick_resume_block = next_block
                ctx._tick_processed = processed
            else:
                if ctx._tick_resume_block != ctx.block_number + 1:
                    raise CaptureError('Cannot complete interrupted liquidity history')
                _write_line(stream, dict(record_type='summary', write_complete=True,
                    pool_rows=len(histories), sha256_before_summary=digest.hexdigest()))
            stream.flush()
            os.fsync(stream.fileno())
        ctx._tick_progress_owned = True
        return next_block is None
    identities = hashlib.sha256()
    for key, entry in sorted(histories.items()):
        identities.update(json.dumps([key, entry['spacing'], entry['emitter'], entry.get('mint_signature')],
                                     separators=(',', ':')).encode() + b'\n')
    expected = dict(record_type='capture_progress', stage='liquidity_history',
                    chain_id=CHAIN_ID, block_number=ctx.block_number,
                    block_hash=ctx.block_hash, pool_set_sha256=identities.hexdigest(),
                    history_definition_sha256=hashlib.sha256((json.dumps(
                        {signature: _ACTIVITY_LAYOUTS[signature] for signature in _TICK_HISTORY_SIGNATURES},
                        sort_keys=True, separators=(',', ':')) + inspect.getsource(_tick_history_apply)
                        + inspect.getsource(build_tick_history)
                        + inspect.getsource(_activity_decode_abi)).encode()).hexdigest())
    ctx._tick_resume_block, ctx._tick_processed = 0, 0
    digest, complete = hashlib.sha256(), False
    if not path.exists() or getattr(ctx, 'overwrite', False):
        with path.open('wb') as stream:
            _write_line(stream, expected, digest)
            stream.flush()
            os.fsync(stream.fileno())
        ctx._tick_checkpoint_digest = digest
        ctx._tick_progress_owned = True
        return False
    with path.open('rb+') as stream:
        line = stream.readline()
        if not line.endswith(b'\n') or json.loads(line) != expected:
            raise CaptureError('Liquidity checkpoint target or pool set differs')
        digest.update(line)
        header_end = committed_end = stream.tell()
        committed_digest = digest.copy()
        # Verify before replaying, so an uncommitted last page cannot mutate state.
        while True:
            line = stream.readline()
            if not line or not line.endswith(b'\n'):
                break
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError):
                raise CaptureError('Liquidity checkpoint contains malformed committed data') from None
            if not isinstance(row, dict):
                raise CaptureError('Liquidity checkpoint record is not an object')
            kind = row.get('record_type')
            if kind == 'summary':
                complete = (row.get('write_complete') is True and not stream.read(1)
                    and row.get('pool_rows') == len(histories)
                    and row.get('sha256_before_summary') == digest.hexdigest())
                if not complete:
                    raise CaptureError('Liquidity checkpoint checksum or count mismatch')
                committed_end, committed_digest = stream.tell(), digest.copy()
                ctx._tick_resume_block = ctx.block_number + 1
                break
            if kind == 'cursor':
                number, count = row.get('next_block'), row.get('processed_logs')
                if (type(number) is not int or not ctx._tick_resume_block <= number <= ctx.block_number + 1
                        or type(count) is not int or count < ctx._tick_processed
                        or row.get('sha256_before_cursor') != digest.hexdigest()):
                    raise CaptureError('Liquidity checkpoint cursor or checksum mismatch')
                ctx._tick_resume_block, ctx._tick_processed = number, count
                digest.update(line)
                committed_end, committed_digest = stream.tell(), digest.copy()
            elif kind in ('tick_history', 'tick_delta'):
                digest.update(line)
            else:
                raise CaptureError('Invalid liquidity checkpoint record')
        stream.seek(header_end)
        seen = set()
        while stream.tell() < committed_end:
            row = json.loads(stream.readline())
            if row.get('record_type') not in ('tick_history', 'tick_delta'):
                continue
            key = (row.get('address'), tuple(row.get('prefix', [])))
            if key not in histories or (row['record_type'] == 'tick_history' and key in seen):
                raise CaptureError('Invalid liquidity checkpoint pool identity')
            seen.add(key)
            entry, words = histories[key], set(row['words'])
            ticks = {tick: (gross, net) for tick, gross, net in row['ticks']}
            if (len(ticks) != len(row['ticks']) or type(row['event_count']) is not int
                    or row['event_count'] < entry['event_count']
                    or any(type(word) is not int for word in words)
                    or any(type(tick) is not int or not CL_MIN_TICK <= tick <= CL_MAX_TICK
                        or tick % entry['spacing'] or type(gross) is not int or type(net) is not int
                        or not 0 <= gross < 1 << 128 or not -(1 << 127) <= net < 1 << 127
                        or abs(net) > gross or (tick // entry['spacing']) >> 8 not in words
                        for tick, (gross, net) in ticks.items())):
                raise CaptureError('Invalid liquidity checkpoint tick balances')
            entry['ticks'].update(ticks)
            entry['words'].update(words)
            entry['event_count'] = row['event_count']
        if not complete:
            stream.seek(committed_end)
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
    ctx._tick_checkpoint_digest = committed_digest
    ctx._tick_progress_owned = True
    say(f'Restored liquidity history through block {ctx._tick_resume_block - 1:,}; '
        f'{ctx._tick_processed:,} scanned logs; complete={complete}')
    return complete


def build_tick_history(ctx, pools):
    """Publish only after complete 0..N history; errors never authorize sparse reads."""
    histories, emitters, v4_managers = {}, {}, set()
    pools = pools.values() if isinstance(pools, dict) else pools
    try:
        target = (_activity_quantity(ctx.block_number), "0x" + _activity_hex(ctx.block_hash, 32).hex())
        for pool in pools:
            family = pool.get("family")
            if pool.get("authenticated") is not True or family not in ("v3", "v4"):
                continue
            address = "0x" + _activity_hex(pool["address"], 20).hex()
            parameters = pool.get("parameters", {})
            spacing_raw = parameters["tick_spacing"]
            if isinstance(spacing_raw, bool) or not isinstance(spacing_raw, (int, str)):
                raise CaptureError("Invalid liquidity history tick spacing")
            spacing = int(spacing_raw)
            cl_bitmap_bounds(spacing)
            native_id, read_address, prefix = None, address, ()
            if family == "v4":
                read_address = CL_STATE_VIEWS.get(address)
                configured_view = parameters.get("state_view")
                if not read_address or (configured_view and configured_view.lower() != read_address.lower()):
                    continue
                native_id = "0x" + _activity_hex(pool["pool_key"], 32).hex()
                prefix = (native_id,)
            key = (read_address.lower(), prefix)
            if key in histories:
                if histories[key]["spacing"] != spacing or histories[key]["emitter"] != (address, native_id):
                    raise CaptureError("Conflicting liquidity history pool definitions")
                continue
            entry = {"spacing": spacing, "ticks": {}, "words": set(), "target": target,
                     "emitter": (address, native_id), "event_count": 0}
            profile_resolver = globals().get('cl_factory_profile')
            profile = profile_resolver(pool) if profile_resolver else None
            entry['mint_signature'] = (profile or {}).get('liquidity_mint_signature',
                                                         _TICK_HISTORY_SIGNATURES[0])
            histories[key] = entry
            emitters[(address, native_id)] = (key, entry)
            if native_id is not None:
                v4_managers.add(address)
        by_topic = {topic: signature for topic, signature in _ACTIVITY_TOPICS.items()
                    if signature in _TICK_HISTORY_SIGNATURES}
        if len(by_topic) != len(_TICK_HISTORY_SIGNATURES):
            raise CaptureError("Missing canonical liquidity history event definitions")
        previous, previous_hash = None, None
        processed, last_progress = 0, time.monotonic()
        restored = tick_history_checkpoint(ctx, histories)
        processed = getattr(ctx, '_tick_processed', 0)
        next_block = getattr(ctx, '_tick_resume_block', 0)
        updates = {}
        prior_progress = getattr(ctx.history, 'on_progress', None)

        def commit_history(number):
            if previous is not None and previous[0] >= number:
                raise CaptureError('Liquidity page cursor precedes its delivered logs')
            tick_history_checkpoint(ctx, histories, write=True, updates=updates,
                                    next_block=number, processed=processed)
            updates.clear()

        ctx.history.on_progress = commit_history
        stream = (ctx.get_logs({"topics": [list(by_topic)]}, next_block, target[0])
                  if histories and not restored and next_block <= target[0] else ())
        try:
            for log in stream:
                processed += 1
                if time.monotonic() - last_progress > 20:
                    say(f"Liquidity history: {processed:,} events through block {log.get('blockNumber')}")
                    last_progress = time.monotonic()
                position = tuple(_activity_quantity(log[name]) for name in ("blockNumber", "transactionIndex", "logIndex"))
                block_hash = "0x" + _activity_hex(log["blockHash"], 32).hex()
                _activity_hex(log["transactionHash"], 32)
                if log.get("removed", False) is not False or position[0] > target[0]:
                    raise CaptureError("Removed or out-of-range liquidity history log")
                if position[0] == target[0] and block_hash != target[1]:
                    raise CaptureError("Liquidity history target block hash mismatch")
                if previous is not None and (position <= previous or (position[0] == previous[0] and
                        (block_hash != previous_hash or position[2] <= previous[2]))):
                    raise CaptureError("Liquidity history logs are duplicated, unordered, or inconsistent")
                previous, previous_hash = position, block_hash
                signature = by_topic.get(log["topics"][0].lower())
                if signature is None:
                    raise CaptureError("Unexpected liquidity history event topic")
                address = "0x" + _activity_hex(log["address"], 20).hex()
                is_v4 = signature == "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"
                if is_v4 and address not in v4_managers:
                    continue
                native_id = "0x" + _activity_hex(log["topics"][1], 32).hex() if is_v4 else None
                matched = emitters.get((address, native_id))
                if matched is None:
                    continue
                key, entry = matched
                if signature.startswith('Mint(') and signature != entry['mint_signature']:
                    raise CaptureError('Authenticated pool emitted an unexpected Mint layout')
                values = _activity_decode_abi(log, _ACTIVITY_LAYOUTS[signature][1])
                delta = int(values["liquidity_delta"] if is_v4 else values["liquidity"])
                if is_v4 and not -(1 << 127) <= delta < 1 << 127:
                    raise CaptureError("V4 liquidity delta exceeds the core signed int128 range")
                if signature == _TICK_HISTORY_SIGNATURES[1]:
                    delta = -delta
                _tick_history_apply(entry, int(values["tick_lower"]), int(values["tick_upper"]), delta)
                updates.setdefault(key, set()).update((int(values['tick_lower']), int(values['tick_upper'])))
                entry["event_count"] += 1
            if not restored:
                commit_history(target[0] + 1)
        finally:
            ctx.history.on_progress = prior_progress
        for entry in histories.values():
            entry["bitmaps"] = dict.fromkeys(entry["words"], 0)
            for tick, (gross, net) in entry["ticks"].items():
                if gross:
                    compressed = tick // entry["spacing"]
                    entry["bitmaps"][compressed >> 8] |= 1 << (compressed & 255)
            entry["evidence"] = {
                "method": "complete_liquidity_event_history", "from_block": 0,
                "to_block": target[0], "block_hash": target[1], "event_count": entry["event_count"],
                "assumptions": ["provider_supplies_complete_canonical_history"],
            }
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        raise CaptureError("Malformed liquidity history input: " + str(exc)) from exc
    if not restored:
        tick_history_checkpoint(ctx, histories, write=True)
    ctx._tick_history = histories
    return histories


def tick_history_entry(ctx, address, prefix_args, spacing):
    key = (address.lower(), tuple(x.lower() if isinstance(x, str) else x for x in prefix_args))
    entry = getattr(ctx, "_tick_history", {}).get(key)
    if entry is not None and (entry["target"] != (ctx.block_number, ctx.block_hash.lower()) or entry["spacing"] != spacing):
        raise CaptureError("Liquidity history target or spacing differs from state capture")
    return entry


def tick_history_positions(ctx, address, prefix_args, spacing):
    entry = tick_history_entry(ctx, address, prefix_args, spacing)
    return None if entry is None else sorted(entry["words"])


def tick_history_validate_bitmap(entry, positions, raw_words):
    if entry is None:
        return
    if positions != sorted(entry["words"]) or len(raw_words) != len(positions):
        raise CaptureError("Missing liquidity history bitmap verification reads")
    for position, raw in zip(positions, raw_words):
        if cl_words(raw, 1)[0] != entry["bitmaps"][position]:
            raise CaptureError("Historical tick initialization disagrees with end-block bitmap")


def tick_history_validate_ticks(entry, ticks):
    if entry is None:
        return
    expected = {tick: balance for tick, balance in entry["ticks"].items() if balance[0]}
    actual = {tick["tick"]: (tick["liquidity_gross"], tick["liquidity_net"]) for tick in ticks}
    if actual != expected or len(actual) != len(ticks) or any(tick.get("initialized") is False for tick in ticks):
        raise CaptureError("Historical tick gross/net liquidity disagrees with end-block state")


def cl_tick_bitmap(ctx, address, signature, prefix_args, spacing, history=None):
    lo, hi = cl_bitmap_bounds(spacing)
    positions = sorted(history["words"]) if history is not None else list(range(lo, hi + 1))
    results = ctx.calls([
        (address, signature, tuple(prefix_args) + (word,)) for word in positions
    ])
    if len(results) != len(positions):
        raise CaptureError("Missing bitmap RPC results")
    tick_history_validate_bitmap(history, positions, results)
    sparse_words, initialized_ticks = [], []
    for position, raw in zip(positions, results):
        bitmap = cl_words(raw, 1)[0]
        if not bitmap:
            continue
        sparse_words.append({"word_position": position, "bitmap": bitmap})
        remaining = bitmap
        while remaining:
            bit = (remaining & -remaining).bit_length() - 1
            tick = (position * 256 + bit) * spacing
            if not CL_MIN_TICK <= tick <= CL_MAX_TICK:
                raise CaptureError("Initialized tick lies outside the TickMath domain")
            initialized_ticks.append(tick)
            remaining &= remaining - 1
    return sparse_words, initialized_ticks, [lo, hi]


def cl_validate_liquidity(ticks, current_tick, active_liquidity):
    running = 0
    at_current = 0
    for item in ticks:
        gross, net = item["liquidity_gross"], item["liquidity_net"]
        if gross <= 0 or abs(net) > gross:
            raise CaptureError("Tick bitmap disagrees with tick liquidity")
        running += net
        if running < 0:
            raise CaptureError("Tick liquidity prefix sum became negative")
        if item["tick"] <= current_tick:
            at_current = running
    if running != 0:
        raise CaptureError("Full-domain tick liquidity net does not sum to zero")
    if at_current != active_liquidity:
        raise CaptureError("Full-domain ticks disagree with current active liquidity")


def cl_decode_tick_v3(tick, raw, slipstream=False):
    w = cl_words(raw, 10 if slipstream else 8)
    result = {
        "tick": tick,
        "liquidity_gross": cl_uint(w[0], 128),
        "liquidity_net": cl_int(w[1], 128),
    }
    if slipstream:
        result.update({
            "staked_liquidity_net": cl_int(w[2], 128),
            "fee_growth_outside_x128": [w[3], w[4]],
            "reward_growth_outside_x128": w[5],
            "tick_cumulative_outside": cl_int(w[6], 56),
            "seconds_per_liquidity_outside_x128": cl_uint(w[7], 160),
            "seconds_outside": cl_uint(w[8], 32),
            "initialized": cl_bool(w[9]),
        })
    else:
        result.update({
            "fee_growth_outside_x128": [w[2], w[3]],
            "tick_cumulative_outside": cl_int(w[4], 56),
            "seconds_per_liquidity_outside_x128": cl_uint(w[5], 160),
            "seconds_outside": cl_uint(w[6], 32),
            "initialized": cl_bool(w[7]),
        })
    if not result["initialized"]:
        raise CaptureError("Bitmap references an uninitialized tick")
    return result


def cl_validate_price(price, tick, liquidity):
    if not CL_MIN_TICK <= tick <= CL_MAX_TICK:
        raise CaptureError("Current tick is outside the TickMath domain")
    if price == 0:
        if liquidity != 0:
            raise CaptureError("Uninitialized pool has nonzero active liquidity")
    elif not CL_MIN_SQRT_PRICE <= price < CL_MAX_SQRT_PRICE:
        raise CaptureError("Current square root price is outside the TickMath domain")


def capture_v3(ctx, pool):
    """Capture CL state independently of whether its pricing model is verified."""
    address = pool["address"].lower()
    ramses = pool.get('factory') == RAMSES_V3_FACTORY
    profile = cl_factory_profile(pool)
    unresolved = []
    verified_semantics = profile is not None and pool.get('family') == 'v3'
    if ramses:
        try:
            ramses_verify_pool(ctx, pool)
        except CaptureError as exc:
            verified_semantics = False
            unresolved.append(str(exc))
    if not verified_semantics:
        unresolved.append('unverified_v3_or_slipstream_pricing_implementation')
    signatures = [
        "slot0()", "liquidity()", "fee()", "tickSpacing()", "token0()",
        "token1()", "factory()", "feeGrowthGlobal0X128()", "feeGrowthGlobal1X128()",
    ]
    raw = ctx.calls([(address, signature, ()) for signature in signatures])
    if len(raw) != len(signatures):
        raise CaptureError("Missing V3 core RPC results")
    slot0 = cl_words(raw[0])
    if len(slot0) not in (6, 7):
        raise CaptureError(f"Unrecognized V3 slot0 layout: {len(slot0)} words")
    slipstream = len(slot0) == 6
    if verified_semantics and slipstream:
        raise CaptureError('Verified V3 source profile requires the seven-word slot0 layout')
    values = [cl_words(value, 1)[0] for value in raw[1:]]
    liquidity = cl_uint(values[0], 128)
    fee = cl_uint(values[1], 24)
    if fee >= 1_000_000:
        raise CaptureError("V3 fee is not below its 1,000,000 denominator")
    spacing = cl_int(values[2], 24)
    actual_tokens = [cl_address(values[3]), cl_address(values[4])]
    if actual_tokens != [token.lower() for token in pool["tokens"]]:
        raise CaptureError("Pool token getters disagree with its creation event")
    factory = cl_address(values[5])
    if pool.get("factory") and factory != pool["factory"].lower():
        raise CaptureError("Pool factory getter disagrees with discovery")
    parameters = pool.get("parameters", {})
    if parameters.get("tick_spacing") is not None and int(parameters["tick_spacing"]) != spacing:
        raise CaptureError("Tick spacing disagrees with discovery")
    price, tick = cl_uint(slot0[0], 160), cl_int(slot0[1], 24)
    cl_validate_price(price, tick, liquidity)

    history, bitmap, ticks, word_bounds = None, None, None, None
    ticks_complete = False
    try:
        history = (tick_history_entry(ctx, address, (), spacing)
                   if verified_semantics and pool.get("authenticated") is True
                   and pool.get("family") == "v3" else None)
        bitmap, indices, word_bounds = cl_tick_bitmap(
            ctx, address, "tickBitmap(int16)", (), spacing, history=history
        )
        tick_raw = ctx.calls([(address, "ticks(int24)", (index,)) for index in indices])
        if len(tick_raw) != len(indices):
            raise CaptureError("Missing initialized-tick RPC results")
        ticks = [cl_decode_tick_v3(index, value, slipstream) for index, value in zip(indices, tick_raw)]
        tick_history_validate_ticks(history, ticks)
        cl_validate_liquidity(ticks, tick, liquidity)
        if price == 0 and ticks:
            raise CaptureError("Uninitialized V3 pool has initialized ticks")
        ticks_complete = True
    except CaptureError as exc:
        # Preserve useful core state on an unknown ABI; provider/archival errors
        # remain fatal, and incomplete ticks never become an executable quote.
        if verified_semantics or (isinstance(exc, RPCError) and not exc.is_revert):
            raise
        unresolved.append("v3_tick_capture_incomplete: " + str(exc))

    balance_raw = ctx.calls([(token, "balanceOf(address)", (address,)) for token in actual_tokens])
    balances = [cl_words(value, 1)[0] for value in balance_raw]
    state = {
        "model": "ramses_v3" if ramses else ("slipstream" if slipstream else "uniswap_v3_compatible"),
        "initialized": price != 0,
        "sqrt_price_x96": price,
        "tick": tick,
        "liquidity": liquidity,
        "fee_pips": fee,
        "fee_denominator": 1_000_000,
        "tick_spacing": spacing,
        "balances": balances,
        "fee_growth_global_x128": [values[6], values[7]],
        "oracle": {
            "observation_index": cl_uint(slot0[2], 16),
            "observation_cardinality": cl_uint(slot0[3], 16),
            "observation_cardinality_next": cl_uint(slot0[4], 16),
            "history_included": False,
            "history_required_for_core_amount_quote": False,
        },
        "unlocked": cl_bool(slot0[-1]),
        "protocol_fee_packed": None if slipstream or ramses else cl_uint(slot0[5], 32),
        "tick_domain": [CL_MIN_TICK, CL_MAX_TICK],
        "bitmap_word_bounds": word_bounds,
        "tick_bitmap": bitmap,
        "ticks": ticks,
        "ticks_complete": ticks_complete,
        "tick_discovery": (dict(history["evidence"], bitmap_and_tick_state_verified=True)
                           if history is not None else {"method": "full_domain_bitmap_scan",
                                                       "complete": ticks_complete}),
    }
    dependencies = []
    activity_dependencies = [address, factory] + actual_tokens
    if ramses:
        state['protocol_fee_pips'] = cl_uint(slot0[5], 24)
        state['protocol_fee_denominator'] = 1_000_000
        state['configured_fee'] = parameters.get('configured_fee')
        state['fee_mutable'] = True
        if state['protocol_fee_pips'] > 1_000_000:
            raise CaptureError('Ramses protocol fee exceeds its millionths denominator')
        if verified_semantics:
            dependencies = ramses_capture_weekly(ctx, pool, state)
            activity_dependencies.extend(item['address'] for item in dependencies)
    if slipstream:
        extra_signatures = ["stakedLiquidity()", "unstakedFee()", "rewardGrowthGlobalX128()"]
        extra_raw = ctx.calls([(address, signature, ()) for signature in extra_signatures])
        state["staked_liquidity"] = cl_uint(cl_words(extra_raw[0], 1)[0], 128)
        state["unstaked_fee_pips"] = cl_uint(cl_words(extra_raw[1], 1)[0], 24)
        state["reward_growth_global_x128"] = cl_words(extra_raw[2], 1)[0]
        if state["staked_liquidity"] > liquidity:
            raise CaptureError("Staked liquidity exceeds total liquidity")
        module_raw = ctx.try_call(factory, "swapFeeModule()")
        if module_raw is None:
            unresolved.append("slipstream_swap_fee_module_not_identified")
        else:
            module = cl_address(cl_words(module_raw, 1)[0])
            state["swap_fee_module"] = module
            if module != CL_ZERO_ADDRESS:
                dependencies.append({"role": "swap_fee_module", "address": module,
                                     "code": ctx.code(module), "storage_complete": False})
                activity_dependencies.append(module)
                unresolved.append("custom_swap_fee_module_requires_adapter_for_stateful_quotes")
    return {
        "state": state,
        "coverage": {"complete": not unresolved, "unresolved": unresolved,
                     "scope": "local_swap_quote_at_captured_block_timestamp" if ramses else "local_swap_quote", "ticks_complete": ticks_complete,
                     "implementation_semantics": "source_runtime_and_linked_libraries_verified" if ramses and verified_semantics else "requires_protocol_code_verification",
                     "token_transfer_semantics": "not_established_by_this_adapter"},
        "dependencies": dependencies,
        "activity_dependencies": sorted(set(activity_dependencies)),
    }


def capture_v4(ctx, pool):
    """Use a verified matching StateView, without guessing singleton storage slots."""
    manager = pool["address"].lower()
    pool_id = pool["pool_key"].lower()
    if not pool_id.startswith("0x") or len(pool_id) != 66:
        raise CaptureError("V4 PoolId must be bytes32")
    parameters = pool.get("parameters", {})
    state_view = parameters.get("state_view") or CL_STATE_VIEWS.get(manager)
    hooks = parameters.get("hooks", CL_ZERO_ADDRESS).lower()
    activity_dependencies = sorted(set([manager] + pool["tokens"] + ([hooks] if hooks != CL_ZERO_ADDRESS else [])))
    if not state_view:
        return {
            "state": None,
            "coverage": {"complete": False, "scope": "local_swap_quote",
                         "unresolved": ["no_verified_state_view_for_v4_manager"]},
            "dependencies": [{"role": "pool_manager", "address": manager,
                              "code": ctx.code(manager), "storage_complete": False}],
            "activity_dependencies": activity_dependencies,
        }
    state_view = state_view.lower()
    verified_key = (ctx.block_hash, manager, state_view)
    if verified_key not in _CL_VERIFIED_STATE_VIEWS:
        actual_manager = cl_address(cl_words(ctx.call(state_view, "poolManager()"), 1)[0])
        if actual_manager != manager:
            raise CaptureError("StateView points at a different PoolManager")
        _CL_VERIFIED_STATE_VIEWS.add(verified_key)
    spacing = int(parameters["tick_spacing"])
    configured_fee = int(parameters["configured_fee"])
    dynamic_fee = configured_fee == 0x800000
    if not dynamic_fee and not 0 <= configured_fee <= 1_000_000:
        raise CaptureError("Invalid configured V4 PoolKey fee")
    encoded_key = abi_encode(
        ["address", "address", "uint24", "int24", "address"],
        [pool["tokens"][0], pool["tokens"][1], configured_fee, spacing, hooks],
    )
    if "0x" + keccak256(encoded_key).hex() != pool_id:
        raise CaptureError("V4 PoolId does not match the complete PoolKey")
    raw = ctx.calls([
        (state_view, "getSlot0(bytes32)", (pool_id,)),
        (state_view, "getLiquidity(bytes32)", (pool_id,)),
        (state_view, "getFeeGrowthGlobals(bytes32)", (pool_id,)),
    ])
    slot0 = cl_words(raw[0], 4)
    liquidity = cl_uint(cl_words(raw[1], 1)[0], 128)
    price, tick = cl_uint(slot0[0], 160), cl_int(slot0[1], 24)
    cl_validate_price(price, tick, liquidity)
    protocol_fee, lp_fee = cl_uint(slot0[2], 24), cl_uint(slot0[3], 24)
    protocol_fees = [protocol_fee & 0xFFF, protocol_fee >> 12]
    if any(fee > 1000 for fee in protocol_fees) or lp_fee > 1_000_000:
        raise CaptureError("Invalid V4 fee state")
    if not dynamic_fee and lp_fee != configured_fee:
        raise CaptureError("Static V4 pool LP fee disagrees with its PoolKey")
    history = (tick_history_entry(ctx, state_view, (pool_id,), spacing)
               if pool.get("authenticated") is True else None)
    bitmap, indices, word_bounds = cl_tick_bitmap(
        ctx, state_view, "getTickBitmap(bytes32,int16)", (pool_id,), spacing, history=history
    )
    tick_raw = ctx.calls([
        (state_view, "getTickInfo(bytes32,int24)", (pool_id, index)) for index in indices
    ])
    if len(tick_raw) != len(indices):
        raise CaptureError("Missing V4 initialized-tick RPC results")
    ticks = []
    for index, value in zip(indices, tick_raw):
        w = cl_words(value, 4)
        ticks.append({"tick": index, "liquidity_gross": cl_uint(w[0], 128),
                      "liquidity_net": cl_int(w[1], 128),
                      "fee_growth_outside_x128": [w[2], w[3]], "initialized": True})
    tick_history_validate_ticks(history, ticks)
    cl_validate_liquidity(ticks, tick, liquidity)
    if price == 0:
        raise CaptureError("Discovered V4 Initialize event has no initialized end-block state")
    permissions = int(hooks, 16) & ((1 << 14) - 1)
    unresolved, dependencies = [], []
    if CL_STATE_VIEWS.get(manager, "").lower() != state_view:
        unresolved.append("unverified_v4_manager_and_state_view_pricing_implementation")
    if hooks != CL_ZERO_ADDRESS:
        dependencies.append({"role": "hook", "address": hooks, "code": ctx.code(hooks),
                             "permissions": permissions, "storage_complete": False})
        if permissions & ((1 << 7) | (1 << 6)):
            unresolved.append("v4_swap_hook_requires_protocol_specific_state_and_quote_adapter")
    state = {
        "model": "uniswap_v4",
        "initialized": True,
        "state_view": state_view,
        "sqrt_price_x96": price,
        "tick": tick,
        "liquidity": liquidity,
        "tick_spacing": spacing,
        "configured_fee": configured_fee,
        "dynamic_fee": dynamic_fee,
        "lp_fee_pips": lp_fee,
        "protocol_fee_packed": protocol_fee,
        "protocol_fee_pips": {"zero_for_one": protocol_fees[0], "one_for_zero": protocol_fees[1]},
        "fee_denominator": 1_000_000,
        # Core combines fees by subtracting the overlap; hooks may override LP fees.
        "effective_fee_pips_before_hooks": {
            "zero_for_one": protocol_fees[0] + lp_fee - protocol_fees[0] * lp_fee // 1_000_000,
            "one_for_zero": protocol_fees[1] + lp_fee - protocol_fees[1] * lp_fee // 1_000_000,
        },
        "fee_growth_global_x128": cl_words(raw[2], 2),
        "hooks": hooks,
        "hook_permissions": permissions,
        "tick_domain": [CL_MIN_TICK, CL_MAX_TICK],
        "bitmap_word_bounds": word_bounds,
        "tick_bitmap": bitmap,
        "ticks": ticks,
        "ticks_complete": True,
        "balances": None,
        "tick_discovery": (dict(history["evidence"], bitmap_and_tick_state_verified=True)
                           if history is not None else {"method": "full_domain_bitmap_scan"}),
        "balance_scope": "singleton_currencies_are_shared_across_pools",
    }
    return {
        "state": state,
        "coverage": {"complete": not unresolved, "unresolved": unresolved,
                     "scope": "local_swap_quote", "ticks_complete": True,
                     "implementation_semantics": "requires_protocol_code_verification",
                     "token_transfer_semantics": "not_established_by_this_adapter"},
        "dependencies": dependencies,
        "activity_dependencies": activity_dependencies,
    }


# Ekubo V3 capture uses the fixed-block context.

EXTRA_SOURCES = [
    "https://docs.ekubo.org/reference/contracts/evm-v3/",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/interfaces/ICore.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/libraries/CoreStorageLayout.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/types/poolState.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/types/poolConfig.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/math/tickBitmap.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/lens/QuoteDataFetcher.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/lens/TWAMMDataFetcher.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/extensions/MEVCapture.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/lens/Ve33DataFetcher.sol",
]

_EXTRA_MASK256 = (1 << 256) - 1
_EXTRA_ZERO = "0x" + "00" * 20
_EXTRA_EKUBO_CORE = "0x00000000000014aa86c5d3c41765bb24e11bd701"
_EXTRA_EKUBO_QUOTE_LENS = "0x5a3f0f1da4ac0c4b937d5685f330704c8e8303f1"
_EXTRA_EKUBO_TWAMM = "0xd47f1b1edcfeabb08f6ebd8fc337c27e636c75ba"
_EXTRA_EKUBO_TWAMM_LENS = "0xdefe25e56a7891cc4c0e1401879f3dc81f1cc4a6"
_EXTRA_EKUBO_MEV = "0x5555ff9ff2757500bf4ee020dcfd0210cffa41be"
# Core matches Sourcify's exact Robinhood runtime. The helpers/MEV runtime
# were reproduced from v3.2.0 with official-checksummed solc 0.8.33, viaIR,
# optimizer runs=9999999, evmVersion=osaka, and validated Core immutables.
# TWAMM's deployed extension differs from that source and has no profile.
_EXTRA_EKUBO_RUNTIME_PROFILES = {
    _EXTRA_EKUBO_CORE: {
        "runtime_code_hash": "0xc5f90c9d0dbc5037f8f9e248f4bb292e7c1824f584eb6550cb4cad525b38c71a",
        "source": "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/Core.sol",
        "verification": "sourcify_4663_exact_runtime_and_v3.2.0_source_match",
    },
    _EXTRA_EKUBO_QUOTE_LENS: {
        "runtime_code_hash": "0xbb6f8820c9ebee9af7c6e91cbfce14b6cc6f72d230979ad067c30fcb60bc2b4e",
        "source": EXTRA_SOURCES[6],
        "verification": "recompiled_runtime_metadata_and_core_immutables",
    },
    _EXTRA_EKUBO_TWAMM_LENS: {
        "runtime_code_hash": "0x9c40aad12723d33bf004d6da212f357d5125b6451924d0cfdcbf9ce74ca81636",
        "source": EXTRA_SOURCES[7],
        "verification": "recompiled_executable_runtime_and_core_twamm_immutables",
    },
    _EXTRA_EKUBO_MEV: {
        "runtime_code_hash": "0x646c7941445dc35d3cce363c48571e740dd5623ef05d30706fbcc46be69b36f5",
        "source": EXTRA_SOURCES[8],
        "verification": "recompiled_runtime_metadata_and_core_accountant_immutables",
    },
}
_EXTRA_EKUBO_MAX_TICK = 88722835
_EXTRA_EKUBO_TICKS_OFFSET = int(
    "435a5eb89a296820174331cf5a3902d9fca683928d56726d8e7acd6efb28c568", 16
)
_EXTRA_EKUBO_BITMAPS_OFFSET = int(
    "3def450d0010a2fef515ce5eba4b363b5a0f42fdd4c53e1c737975db05a2e3a5", 16
)
_EXTRA_EKUBO_BITMAP_INDEX_OFFSET = 89421695


class _ExtraNoRuntimeCode(ValueError):
    """A dependency is absent at this block, not an RPC transport failure."""


def _extra_raise_if_aborted(ctx, exc):
    """Fatal RPC cancellation must cross optional-probe and per-pool boundaries."""
    rpc = getattr(ctx, "rpc", None)
    for name in ("abort", "abortEvent"):
        event = getattr(rpc, name, None)
        if event is not None and callable(getattr(event, "is_set", None)) and event.is_set():
            raise exc


def _extra_lens_can_partition(exc):
    """Only execution or payload-size limits can justify a smaller tick interval."""
    if not isinstance(exc, RPCError):
        return False
    message = exc.message.lower()
    # Do not turn a per-account, access, retention or transport failure into a
    # range-size problem, even when its message contains the word 'exceeded'.
    access_or_capacity = (
        "authoriz", "forbidden", "api key", "subscription", "archive", "historical",
        "recent blocks", "missing trie", "not canonical", "header not found",
        "quota", "credit", "throughput", "compute unit", "rate limit", "rate-limit",
        "billing", "monthly", "daily", "requests per", "plan access",
    )
    if any(term in message for term in access_or_capacity):
        return False
    if exc.is_revert:
        return True
    return any(term in message for term in (
        "gas required exceeds", "gas limit exceeded", "exceeds gas limit", "gas cap",
        "response size", "response too large", "result size", "result too large",
        "return data limit", "returndata limit", "request too large", "payload too large",
        "too many results", "query returned more",
    ))


def _extra_int(value):
    if isinstance(value, bool):
        raise ValueError("Boolean used where an integer is required")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 16 if value.lower().startswith("0x") else 10)
    raise ValueError("Expected an integer or integer string")


def _extra_address(value):
    if not isinstance(value, str) or not value.startswith("0x") or len(value) != 42:
        raise ValueError("Expected a 20-byte address")
    int(value[2:], 16)
    return value.lower()


def _extra_word(value):
    value = _extra_int(value)
    if not 0 <= value <= _EXTRA_MASK256:
        raise ValueError("Word outside uint256")
    return "0x" + format(value, "064x")


def _extra_words(raw, exact=None):
    if not isinstance(raw, str) or not raw.startswith("0x") or (len(raw) - 2) % 64:
        raise ValueError("Malformed ABI/storage result")
    data = bytes.fromhex(raw[2:])
    words = [int.from_bytes(data[i:i + 32], "big") for i in range(0, len(data), 32)]
    if exact is not None and len(words) != exact:
        raise ValueError("Unexpected ABI/storage result length")
    return words


def _extra_unsigned(word, bits):
    if not 0 <= word < (1 << bits):
        raise ValueError("Noncanonical unsigned ABI integer")
    return word


def _extra_signed_bits(word, bits):
    word &= (1 << bits) - 1
    return word - (1 << bits) if word & (1 << (bits - 1)) else word


def _extra_signed_abi(word, bits):
    value = _extra_signed_bits(word, bits)
    if word != value & _EXTRA_MASK256:
        raise ValueError("Noncanonical signed ABI integer")
    return value


def _extra_block_ref(ctx):
    return getattr(ctx, "block_ref", {"blockHash": ctx.block_hash, "requireCanonical": True})


def _extra_sload(ctx, address, slots):
    """Ekubo sload(): selector + bare slots, returning bare words (NOT array ABI)."""
    results = []
    slots = list(slots)
    selector = keccak256(b"sload()")[:4].hex()
    for start in range(0, len(slots), 100):
        batch = slots[start:start + 100]
        payload = "0x" + selector + "".join(format(s & _EXTRA_MASK256, "064x") for s in batch)
        raw = ctx.raw("eth_call", [{"to": address, "data": payload}, _extra_block_ref(ctx)])
        results.extend(_extra_words(raw, len(batch)))
    return results


def _extra_dependency(ctx, address, role):
    address = _extra_address(address)
    code = ctx.code(address)
    if not isinstance(code, str) or not code.startswith("0x"):
        raise ValueError("Malformed runtime code")
    code_bytes = bytes.fromhex(code[2:])
    if not code_bytes:
        raise _ExtraNoRuntimeCode("Dependency has no runtime code at the pinned block")
    return {
        "address": address,
        "role": role,
        "runtime_code_hash": "0x" + keccak256(code_bytes).hex(),
        "runtime_code_bytes": len(code_bytes),
    }


def _extra_authenticated_dependency(ctx, address, role):
    dependency = _extra_dependency(ctx, address, role)
    profile = _EXTRA_EKUBO_RUNTIME_PROFILES.get(address.lower())
    verified = bool(profile and dependency["runtime_code_hash"] == profile["runtime_code_hash"])
    dependency["runtime_independently_matched_to_source"] = verified
    if profile:
        dependency["source"] = profile["source"]
        dependency["verification"] = profile["verification"] if verified else "runtime_mismatch"
    return dependency


def _extra_curve(config):
    tail = config & ((1 << 32) - 1)
    extension = "0x" + format(config >> 96, "040x")
    result = {
        "config": _extra_word(config),
        "extension": extension,
        "fee_numerator": (config >> 32) & ((1 << 64) - 1),
        "fee_denominator": 1 << 64,
        "tick_price_base_numerator": 1000001,
        "tick_price_base_denominator": 1000000,
    }
    if tail & (1 << 31):
        spacing = tail & ((1 << 31) - 1)
        if not spacing:
            raise ValueError("Concentrated pool has zero tick spacing")
        result.update(curve="concentrated", tick_spacing=spacing)
    else:
        amp = (tail >> 24) & 127
        center = _extra_signed_bits(tail, 24) * 16
        if amp > 26 or not -_EXTRA_EKUBO_MAX_TICK <= center <= _EXTRA_EKUBO_MAX_TICK:
            raise ValueError("Invalid Ekubo V3 stableswap configuration")
        width = _EXTRA_EKUBO_MAX_TICK >> amp
        result.update(
            curve="full_range" if tail == 0 else "stableswap",
            amplification=amp,
            center_tick=center,
            lower_tick=max(-_EXTRA_EKUBO_MAX_TICK, center - width),
            upper_tick=min(_EXTRA_EKUBO_MAX_TICK, center + width),
        )
    return result


def _extra_decode_tick_array(raw, lower, upper):
    words = _extra_words(raw)
    if len(words) < 2 or words[0] != 32:
        raise ValueError("Malformed Ekubo tick-array offset")
    count = words[1]
    if len(words) != 2 + 2 * count:
        raise ValueError("Truncated or unexpected Ekubo tick array")
    ticks = []
    previous = None
    for i in range(count):
        index = _extra_signed_abi(words[2 + 2 * i], 32)
        delta = _extra_signed_abi(words[3 + 2 * i], 128)
        if not lower <= index <= upper or (previous is not None and index <= previous):
            raise ValueError("Unsorted, duplicate or out-of-range initialized tick")
        ticks.append((index, delta))
        previous = index
    return ticks


def _extra_ekubo_lens_ticks(ctx, lens, key, spacing):
    """Partition the ENTIRE domain if the provider's gas/return limit is exceeded."""
    pending = [(-_EXTRA_EKUBO_MAX_TICK, _EXTRA_EKUBO_MAX_TICK)]
    ticks = []
    while pending:
        lower, upper = pending.pop()
        try:
            raw = ctx.call(lens, "getInitializedTicksInRange((address,address,bytes32),int32,int32)",
                           (key, lower, upper))
        except Exception as exc:
            _extra_raise_if_aborted(ctx, exc)
            if not _extra_lens_can_partition(exc):
                raise
            # A broken getter will fail after one descending path, rather than
            # being interpreted as millions of empty intervals.
            if upper - lower < max(1, spacing * 256):
                raise
            middle = (lower + upper) // 2
            pending.append((middle + 1, upper))
            pending.append((lower, middle))
            continue
        # Decode failures are not gas-limit failures and must never become empty ticks.
        ticks.extend(_extra_decode_tick_array(raw, lower, upper))
    return ticks


def _extra_ekubo_bitmap_ticks(ctx, manager, pool_id, spacing):
    """Full-domain fallback for another compatible Core without its own lens."""
    first = ((-_EXTRA_EKUBO_MAX_TICK // spacing) + _EXTRA_EKUBO_BITMAP_INDEX_OFFSET) >> 8
    last = ((_EXTRA_EKUBO_MAX_TICK // spacing) + _EXTRA_EKUBO_BITMAP_INDEX_OFFSET) >> 8
    ticks = []
    base = pool_id + _EXTRA_EKUBO_BITMAPS_OFFSET
    for start in range(first, last + 1, 100):
        indices = list(range(start, min(start + 100, last + 1)))
        bitmaps = _extra_sload(ctx, manager, [base + i for i in indices])
        for word_index, bitmap in zip(indices, bitmaps):
            while bitmap:
                lowest = bitmap & -bitmap
                bit = lowest.bit_length() - 1
                tick = (((word_index << 8) + bit) - _EXTRA_EKUBO_BITMAP_INDEX_OFFSET) * spacing
                if not -_EXTRA_EKUBO_MAX_TICK <= tick <= _EXTRA_EKUBO_MAX_TICK:
                    raise ValueError("Initialized Ekubo bitmap bit outside legal domain")
                ticks.append((tick, None))
                bitmap ^= lowest
    return ticks


def _extra_ekubo_complete_ticks(ctx, manager, pool_id, key, parameters, current_tick, liquidity):
    spacing = parameters["tick_spacing"]
    custom_lens = parameters.get("quote_data_fetcher")
    lens = custom_lens or (_EXTRA_EKUBO_QUOTE_LENS if manager == _EXTRA_EKUBO_CORE else None)
    dependencies = []
    if lens:
        lens = _extra_address(lens)
        # A missing historical helper is a normal reason to use the full storage fallback.
        try:
            dependency = _extra_authenticated_dependency(ctx, lens, "quote_data_fetcher")
        except Exception as exc:
            _extra_raise_if_aborted(ctx, exc)
            if isinstance(exc, _ExtraNoRuntimeCode) or (isinstance(exc, RPCError) and exc.is_revert):
                lens = None
            else:
                raise
        else:
            if not dependency["runtime_independently_matched_to_source"]:
                raise ValueError("Ekubo quote data fetcher runtime is unverified")
            dependencies.append(dependency)
    if lens:
        candidates = _extra_ekubo_lens_ticks(ctx, lens, key, spacing)
        method = "complete_domain_lens_with_adaptive_partition"
    else:
        candidates = _extra_ekubo_bitmap_ticks(ctx, manager, pool_id, spacing)
        method = "complete_domain_storage_bitmap"
    candidates.sort()
    if len({number for number, _ in candidates}) != len(candidates):
        raise ValueError("Duplicate initialized Ekubo tick")
    raw_ticks = _extra_sload(ctx, manager,
                            [pool_id + _EXTRA_EKUBO_TICKS_OFFSET + number for number, _ in candidates])
    output = []
    running = 0
    current_liquidity = 0
    for (number, lens_delta), word in zip(candidates, raw_ticks):
        delta = _extra_signed_bits(word, 128)
        gross = word >> 128
        if number % spacing or gross == 0 or abs(delta) > gross:
            raise ValueError("Invalid initialized Ekubo tick data")
        if lens_delta is not None and lens_delta != delta:
            raise ValueError("Quote lens and Core tick storage disagree")
        running += delta
        if running < 0 or running >= (1 << 128):
            raise ValueError("Invalid accumulated Ekubo liquidity")
        if number <= current_tick:
            current_liquidity = running
        # Canonical cross-family naming: source liquidityDelta -> liquidity_net;
        # source liquidityNet counts all positions using the boundary -> liquidity_gross.
        output.append({"tick": number, "liquidity_net": delta, "liquidity_gross": gross, "initialized": True})
    if running != 0 or current_liquidity != liquidity:
        raise ValueError("Full tick set does not reconcile to current Ekubo liquidity")
    return output, method, dependencies


def _extra_twamm_state(ctx, lens, extension, key, base):
    address_word = _extra_words(ctx.call(lens, "TWAMM_EXTENSION()"), 1)[0]
    if "0x" + format(_extra_unsigned(address_word, 160), "040x") != extension:
        raise ValueError("TWAMM data fetcher targets another extension")
    words = _extra_words(ctx.call(lens, "getPoolState((address,address,bytes32))", (key,)))
    # One dynamic struct return: outer offset, seven heads, then a static-tuple array.
    if len(words) < 9 or words[0] != 32 or words[7] != 224:
        raise ValueError("Malformed TWAMM state tuple")
    count = words[8]
    if len(words) != 9 + 3 * count:
        raise ValueError("Truncated TWAMM sale-rate schedule")
    sqrt_ratio = _extra_unsigned(words[1], 96)
    tick = _extra_signed_abi(words[2], 32)
    liquidity = _extra_unsigned(words[3], 128)
    if (sqrt_ratio, tick, liquidity) != (base["sqrt_price"]["raw"], base["tick"], base["liquidity"]):
        raise ValueError("TWAMM helper and Core state disagree")
    last_execution = _extra_unsigned(words[4], 64)
    if last_execution > ctx.block_timestamp:
        raise ValueError("TWAMM execution time is after the pinned block")
    changes = []
    previous_time = last_execution
    for i in range(count):
        time = _extra_unsigned(words[9 + i * 3], 64)
        if time <= previous_time:
            raise ValueError("Unsorted TWAMM sale-rate schedule")
        changes.append({
            "timestamp": time,
            "sale_rate_delta0": _extra_signed_abi(words[10 + i * 3], 112),
            "sale_rate_delta1": _extra_signed_abi(words[11 + i * 3], 112),
        })
        previous_time = time
    return {
        "type": "twamm",
        "last_virtual_order_execution_time": last_execution,
        "sale_rate0": _extra_unsigned(words[5], 112),
        "sale_rate1": _extra_unsigned(words[6], 112),
        "sale_rate_deltas": changes,
        "sale_rate_encoding": "Q80.32 token base-units per second",
        "virtual_orders_materialized": False,
        "quote_timestamp": ctx.block_timestamp,
    }


def _extra_ekubo_extension(ctx, manager, pool_id, key, config, state, parameters):
    extension = config["extension"]
    if extension == _EXTRA_ZERO:
        return {"type": "none"}, [], []
    dependency = _extra_authenticated_dependency(ctx, extension, "ekubo_extension")
    registration_slot = int.from_bytes(keccak256(int(extension, 16).to_bytes(32, "big") + bytes(32)), "big")
    registered = _extra_sload(ctx, manager, [registration_slot])[0]
    dependency["core_registration"] = registered
    if registered != 1:
        raise ValueError("Ekubo extension is not canonically registered at the pinned block")
    dependencies = [dependency]
    if extension == _EXTRA_EKUBO_TWAMM:
        lens = _extra_address(parameters.get("twamm_data_fetcher", _EXTRA_EKUBO_TWAMM_LENS))
        lens_dependency = _extra_authenticated_dependency(ctx, lens, "twamm_data_fetcher")
        dependencies.append(lens_dependency)
        if not lens_dependency["runtime_independently_matched_to_source"]:
            raise ValueError("Ekubo TWAMM data fetcher runtime is unverified")
        captured = _extra_twamm_state(ctx, lens, extension, key, state)
        captured["runtime_independently_matched_to_source"] = False
        captured["local_simulation_supported"] = False
        return captured, dependencies, [
            "ekubo_twamm_deployed_extension_differs_from_referenced_source; "
            "captured_sale_rate_schedule_does_not_verify_virtual_order_execution"
        ]
    if extension == _EXTRA_EKUBO_MEV:
        word = _extra_sload(ctx, extension, [pool_id])[0]
        # Core savedBalances storage is keccak256(abi.encode(owner,token0,token1,salt)).
        encoded = (int(extension, 16).to_bytes(32, "big") +
                   int(key[0], 16).to_bytes(32, "big") + int(key[1], 16).to_bytes(32, "big") +
                   pool_id.to_bytes(32, "big"))
        saved_slot = int.from_bytes(keccak256(encoded), "big")
        saved = _extra_sload(ctx, manager, [saved_slot])[0]
        captured = {
            "type": "mev_capture",
            "last_update_time_uint32": word >> 224,
            "last_tick": _extra_signed_bits(word, 32),
            "saved_balance0_raw": saved >> 128,
            "saved_balance1_raw": saved & ((1 << 128) - 1),
            "saved_balance_nonzero_offset": 1,
            "saved_balance0": max(0, (saved >> 128) - 1),
            "saved_balance1": max(0, (saved & ((1 << 128) - 1)) - 1),
            "requires_forwarded_swap": True,
            "forwarding": {
                "entrypoint": "Core.forward to MEVCapture with abi.encode(PoolKey,SwapParameters)",
                "direct_core_swap_reverts": True if dependency["runtime_independently_matched_to_source"] else None,
                "authorization": "any_current_Core_locker; forwardee_accepts_only_verified_Core",
                "authorization_verified": dependency["runtime_independently_matched_to_source"],
            },
            "additional_fee_numerator": "min(uint64_max, floor(floor(abs(tick_after - tick_last) * 2^64 / tick_spacing) * core_fee_numerator / 2^64))",
            "additional_fee_denominator": 1 << 64,
            "last_tick_rule": "use_captured_last_tick_if_last_update_time_equals_uint32(quote_timestamp); otherwise_reset_to_pre_swap_Core_tick",
            "quote_timestamp": ctx.block_timestamp,
        }
        missing = [] if dependency["runtime_independently_matched_to_source"] else [
            "ekubo_mev_extension_runtime_and_forwarding_authorization_unverified"
        ]
        return captured, dependencies, missing
    ve33_lens = parameters.get("ve33_data_fetcher")
    if ve33_lens:
        lens = _extra_address(ve33_lens)
        target = _extra_words(ctx.call(lens, "VE33_EXTENSION()"), 1)[0]
        if _extra_unsigned(target, 160) != int(extension, 16) or config["fee_numerator"] != 0:
            raise ValueError("Invalid Ve33 helper or nonzero Core fee")
        # Dynamic bytes32[] ABI, written explicitly because the common encoder
        # only needs static scalar/tuple arguments for the rest of this fragment.
        data = "0x" + keccak256(b"getPoolSwapFees(bytes32[])")[:4].hex()
        data += format(32, "064x") + format(1, "064x") + format(pool_id, "064x")
        raw = ctx.raw("eth_call", [{"to": lens, "data": data}, _extra_block_ref(ctx)])
        values = _extra_words(raw, 3)
        if values[:2] != [32, 1]:
            raise ValueError("Malformed Ve33 fee array")
        fee = _extra_unsigned(values[2], 64)
        dependencies.append(_extra_authenticated_dependency(ctx, lens, "ve33_data_fetcher"))
        return {"type": "ve33", "swap_fee_numerator": fee, "swap_fee_denominator": 1 << 64,
                "requires_forwarded_swap": True, "forwarding_authorization_verified": False}, dependencies, [
                    "ekubo_ve33_extension_lens_and_forwarded_swap_semantics_unverified"
                ]
    return {
        "type": "unresolved_extension",
        "address": extension,
        "callpoint_byte": int(extension[2:4], 16),
    }, dependencies, [
        "Ekubo extension code was identified, but its storage, authorization and quote dependencies "
        "have no complete adapter; base Core state alone is insufficient."
    ]


def capture_ekubo(ctx, pool):
    """Return a full Core quote snapshot, plus known extension state, at ctx's block."""
    state = {"model": "ekubo_v3", "source_version": "v3.2.0", "ticks_complete": False, "ticks": None}
    result = {"state": state, "coverage": {"complete": False, "unresolved": [],
              "scope": "local_swap_quote_at_captured_block_timestamp",
              "assumptions": ["ordinary_erc20_transfers", "captured_block_timestamp"]},
              "dependencies": [], "activity_dependencies": []}
    unresolved = result["coverage"]["unresolved"]
    phase = "pool identity/configuration"
    try:
        manager = _extra_address(pool["address"])
        core = _extra_authenticated_dependency(ctx, manager, "ekubo_core")
        result["dependencies"].append(core)
        core_verified = core["runtime_independently_matched_to_source"]
        profile = _EXTRA_EKUBO_RUNTIME_PROFILES.get(manager)
        result["implementation"] = {
            "runtime_code_hash": core["runtime_code_hash"],
            "runtime_independently_matched_to_source": core_verified,
            "profile": dict(profile, protocol="ekubo_v3") if profile else None,
        }
        state["core_runtime_verified"] = core_verified
        if not core_verified:
            unresolved.append(
                "Unverified Ekubo Core runtime: the captured fields use the referenced V3 storage "
                "layout, but this manager's code and execution semantics are not verified by this adapter."
            )
        tokens = [_extra_address(t) for t in pool["tokens"]]
        if len(tokens) != 2 or int(tokens[0], 16) >= int(tokens[1], 16):
            raise ValueError("Ekubo tokens must be two distinct sorted addresses")
        parameters = dict(pool.get("parameters") or {})
        config_value = _extra_int(parameters["config"])
        config_hex = _extra_word(config_value)
        config = _extra_curve(config_value)
        pool_id = _extra_int(pool["pool_key"])
        _extra_word(pool_id)
        encoded_key = (int(tokens[0], 16).to_bytes(32, "big") +
                       int(tokens[1], 16).to_bytes(32, "big") + config_value.to_bytes(32, "big"))
        if int.from_bytes(keccak256(encoded_key), "big") != pool_id:
            raise ValueError("Ekubo PoolId does not match token addresses and config")
        key = (tokens[0], tokens[1], config_hex)
        result["activity_dependencies"] = [manager, config["extension"]] if config["extension"] != _EXTRA_ZERO else [manager]
        phase = "packed Core state"
        packed = _extra_sload(ctx, manager, [pool_id])[0]
        sqrt_ratio = packed >> 160
        if not packed or not sqrt_ratio:
            raise ValueError("Discovered Ekubo pool is not initialized at the pinned block")
        tick = _extra_signed_bits(packed >> 128, 32)
        liquidity = packed & ((1 << 128) - 1)
        if not -_EXTRA_EKUBO_MAX_TICK - 1 <= tick <= _EXTRA_EKUBO_MAX_TICK:
            raise ValueError("Ekubo stored tick outside legal domain")
        exponent = sqrt_ratio >> 94
        mantissa = sqrt_ratio & ((1 << 94) - 1)
        state.update({
            "initialized": True,
            "packed_pool_state": _extra_word(packed),
            "curve_parameters": config,
            "fee": {"numerator": config["fee_numerator"], "denominator": config["fee_denominator"]},
            "sqrt_price": {"raw": sqrt_ratio, "encoding": "ekubo_uint96",
                           "value_x128": mantissa << (2 + 32 * exponent)},
            "tick": tick,
            "liquidity": liquidity,
            "quote_timestamp": ctx.block_timestamp,
            "tick_domain": [-_EXTRA_EKUBO_MAX_TICK, _EXTRA_EKUBO_MAX_TICK],
        })
        if not core_verified:
            state["tick_capture"] = "skipped_unverified_core_runtime"
            state["extension_state"] = {"type": "not_captured_unverified_core", "address": config["extension"]}
            unresolved.append("initialized_ticks_and_extension_state_not_captured_for_unverified_core")
            return result
        if config["curve"] == "concentrated":
            phase = "full initialized tick domain"
            state["tick_spacing"] = config["tick_spacing"]
            extraction_parameters = dict(config)
            if parameters.get("quote_data_fetcher"):
                extraction_parameters["quote_data_fetcher"] = parameters["quote_data_fetcher"]
            ticks, method, dependencies = _extra_ekubo_complete_ticks(
                ctx, manager, pool_id, key, extraction_parameters, tick, liquidity)
            state.update(ticks=ticks, tick_capture=method, ticks_complete=True)
            result["dependencies"].extend(dependencies)
        else:
            # Stableswap/full-range use config-derived boundaries and one stored
            # liquidity value, rather than an initialized-tick storage mapping.
            state.update(ticks=[], tick_capture="boundaries_from_pool_config", ticks_complete=True)
        try:
            extension_state, dependencies, missing = _extra_ekubo_extension(
                ctx, manager, pool_id, key, config, state, parameters)
            state["extension_state"] = extension_state
            result["dependencies"].extend(dependencies)
            unresolved.extend(missing)
        except Exception as exc:
            _extra_raise_if_aborted(ctx, exc)
            unresolved.append("Ekubo extension state capture failed (" + type(exc).__name__ + ").")
        result["coverage"]["complete"] = not unresolved
    except Exception as exc:
        _extra_raise_if_aborted(ctx, exc)
        # Retain the discovered pool and any already captured fields; never replace
        # a failed state or tick read with an empty/zero-liquidity pool.
        unresolved.append("Ekubo " + phase + " capture failed (" + type(exc).__name__ + ").")
    return result


# Algebra Integral ticks are never compressed by the current tick spacing:
# spacing can change while previously initialized ticks remain.

ALGEBRA_SOURCES = [
    "https://github.com/cryptoalgebra/Algebra/blob/1ff43e11407872f7c09b001cdeee1a59d2c334ec/src/core/contracts/interfaces/pool/IAlgebraPoolState.sol",
    "https://github.com/cryptoalgebra/Algebra/blob/1ff43e11407872f7c09b001cdeee1a59d2c334ec/src/core/contracts/libraries/TickTree.sol",
    "https://github.com/cryptoalgebra/Algebra/blob/1ff43e11407872f7c09b001cdeee1a59d2c334ec/src/core/contracts/libraries/TickManagement.sol",
]

_algebra_MIN_TICK = -887272
_algebra_MAX_TICK = 887272
_algebra_SECOND_LAYER_OFFSET = 3466
_algebra_ZERO_ADDRESS = "0x" + "0" * 40


def _algebra_note(issues, message):
    if message not in issues:
        issues.append(message)


def _algebra_decode(raw, types):
    """Decode a static ABI tuple, checking widths and signed extension."""
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise ValueError("response is not 0x-prefixed ABI data")
    if len(raw) != 2 + 64 * len(types):
        raise ValueError("unexpected static ABI return length")
    data = bytes.fromhex(raw[2:])
    if len(data) != 32 * len(types):
        raise ValueError("noncanonical ABI hexadecimal encoding")
    decoded = []
    for index, kind in enumerate(types):
        word = int.from_bytes(data[index * 32:(index + 1) * 32], "big")
        if kind == "address":
            if word >= 1 << 160:
                raise ValueError("noncanonical address word")
            decoded.append("0x" + format(word, "040x"))
        elif kind == "bool":
            if word not in (0, 1):
                raise ValueError("noncanonical bool word")
            decoded.append(bool(word))
        elif kind.startswith("uint"):
            bits = int(kind[4:])
            if word >= 1 << bits:
                raise ValueError("unsigned ABI word exceeds declared width")
            decoded.append(word)
        elif kind.startswith("int"):
            bits = int(kind[3:])
            value = word - (1 << 256) if word & (1 << 255) else word
            if not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
                raise ValueError("noncanonical signed ABI word")
            decoded.append(value)
        else:
            raise ValueError("unsupported static ABI type")
    return decoded


def _algebra_read_many(ctx, specs, evidence, failures, issues):
    """Specs are (name, address, signature, args, static_return_types)."""
    if not specs:
        return {}
    queries = [(spec[1], spec[2], tuple(spec[3])) for spec in specs]
    # ctx handles genuine batch limits and permits None only for nonfatal EVM
    # reverts. Transport, authorization, retention, canonicality and malformed
    # batch errors must propagate; retrying them per item would hide the cause.
    results = list(ctx.calls(queries, allow_failure=True))
    if len(results) != len(specs):
        raise ValueError("batch returned the wrong number of results")

    values = {}
    for index, (spec, raw) in enumerate(zip(specs, results)):
        name, address, signature, args, types = spec
        record = {
            "name": name, "address": address, "signature": signature,
            "args": list(args), "raw": raw,
        }
        evidence.append(record)
        if raw is None:
            reason = "call_failed_or_reverted"
        else:
            try:
                values[name] = _algebra_decode(raw, types)
                continue
            except (TypeError, ValueError, OverflowError) as exc:
                reason = "invalid_abi_response: " + str(exc)
        values[name] = None
        record["error"] = reason
        failures.append({
            "address": address, "signature": signature,
            "args": list(args), "error": reason,
        })
        _algebra_note(issues, "Algebra read failed for " + name + ": " + reason)
    return values


def _algebra_set_bits(word):
    while word:
        low = word & -word
        yield low.bit_length() - 1
        word ^= low


def _algebra_capture_ticks(ctx, address, safe, evidence, failures):
    """Enumerate the complete sparse tree, then verify its linked tick list."""
    issues = []
    root_read = _algebra_read_many(ctx, [
        ("tick_tree_root", address, "tickTreeRoot()", (), ("uint32",)),
    ], evidence, failures, issues)
    tree = {
        "coordinate_system": "uncompressed_tick_index",
        "second_layer_offset": _algebra_SECOND_LAYER_OFFSET,
        "root": None, "second_layer": [], "bitmap_words": [],
        "enumeration_complete": False,
    }
    if root_read["tick_tree_root"] is None:
        return {"ticks": None, "tick_tree": tree}, issues
    root = root_read["tick_tree_root"][0]
    tree["root"] = root
    min_word = _algebra_MIN_TICK >> 8
    max_word = _algebra_MAX_TICK >> 8
    max_root = (max_word + _algebra_SECOND_LAYER_OFFSET) >> 8
    root_indexes = []
    for index in _algebra_set_bits(root):
        if index > max_root:
            _algebra_note(issues, "Tick tree root has an out-of-domain node: " + str(index))
        else:
            root_indexes.append(index)
    second = _algebra_read_many(ctx, [
        ("second_layer:" + str(index), address, "tickTreeSecondLayer(int16)",
         (index,), ("uint256",)) for index in root_indexes
    ], evidence, failures, issues)
    leaf_indexes = []
    for index in root_indexes:
        response = second["second_layer:" + str(index)]
        if response is None:
            continue
        word = response[0]
        tree["second_layer"].append({"index": index, "word": word})
        if not word:
            _algebra_note(issues, "Tick tree points to an empty second-layer node: " + str(index))
        for bit in _algebra_set_bits(word):
            leaf = (index << 8) + bit - _algebra_SECOND_LAYER_OFFSET
            if not min_word <= leaf <= max_word:
                _algebra_note(issues, "Tick tree points to an out-of-domain leaf: " + str(leaf))
            else:
                leaf_indexes.append(leaf)
    leaves = _algebra_read_many(ctx, [
        ("tick_word:" + str(index), address, "tickTable(int16)",
         (index,), ("uint256",)) for index in leaf_indexes
    ], evidence, failures, issues)
    bitmap_ticks = set()
    for index in leaf_indexes:
        response = leaves["tick_word:" + str(index)]
        if response is None:
            continue
        word = response[0]
        tree["bitmap_words"].append({"word_position": index, "word": word})
        if not word:
            _algebra_note(issues, "Tick tree points to an empty tick word: " + str(index))
        for bit in _algebra_set_bits(word):
            tick = (index << 8) + bit
            if not _algebra_MIN_TICK <= tick <= _algebra_MAX_TICK:
                _algebra_note(issues, "Tick bitmap contains an out-of-domain tick: " + str(tick))
            else:
                bitmap_ticks.add(tick)

    # MIN/MAX nodes permanently anchor the list, including when their bitmap
    # bits are clear and their gross liquidity is zero.
    tick_indexes = sorted(bitmap_ticks | {_algebra_MIN_TICK, _algebra_MAX_TICK})
    tick_reads = _algebra_read_many(ctx, [
        ("tick:" + str(tick), address, "ticks(int24)", (tick,),
         ("uint256", "int128", "int24", "int24", "uint256", "uint256"))
        for tick in tick_indexes
    ], evidence, failures, issues)
    ticks = []
    for index in tick_indexes:
        row = tick_reads["tick:" + str(index)]
        if row is None:
            continue
        ticks.append({
            "tick": index, "liquidity_gross": row[0], "liquidity_net": row[1],
            "previous_tick": row[2], "next_tick": row[3],
            "fee_growth_outside0_x128": row[4], "fee_growth_outside1_x128": row[5],
            "bitmap_initialized": index in bitmap_ticks,
            "list_sentinel": index in (_algebra_MIN_TICK, _algebra_MAX_TICK),
        })
        if index in bitmap_ticks and row[0] == 0:
            _algebra_note(issues, "Initialized bitmap tick has zero gross liquidity: " + str(index))
        if abs(row[1]) > row[0]:
            _algebra_note(issues, "Tick net liquidity exceeds gross liquidity: " + str(index))

    if not issues:
        for offset, row in enumerate(ticks):
            expected_prev = ticks[offset - 1]["tick"] if offset else _algebra_MIN_TICK
            expected_next = ticks[offset + 1]["tick"] if offset + 1 < len(ticks) else _algebra_MAX_TICK
            if row["previous_tick"] != expected_prev or row["next_tick"] != expected_next:
                _algebra_note(issues, "Tick tree and linked-list adjacency disagree at " + str(row["tick"]))
        if sum(row["liquidity_net"] for row in ticks) != 0:
            _algebra_note(issues, "Net liquidity over the full tick range does not sum to zero")
        if safe[0] != 0:
            active = sum(row["liquidity_net"] for row in ticks if row["tick"] <= safe[1])
            if active != safe[4]:
                _algebra_note(issues, "Full tick liquidity does not reproduce active liquidity")
            previous = max((row["tick"] for row in ticks if row["tick"] <= safe[1]), default=_algebra_MIN_TICK)
            following = min((row["tick"] for row in ticks if row["tick"] > safe[1]), default=_algebra_MAX_TICK)
            if safe[5] != following or safe[6] != previous:
                _algebra_note(issues, "Global next/previous ticks disagree with the full tick list")
    tree["enumeration_complete"] = not issues
    tree["initialized_tick_count"] = len(bitmap_ticks)
    tree["captured_tick_count_including_sentinels"] = len(ticks)
    return {"ticks": ticks, "tick_tree": tree}, issues


def capture_algebra(ctx, pool):
    """Capture Integral core quote state; plugins are explicit dependencies.

    Integer values remain Python integers for the exporter's lossless JSON
    serializer.  A failed read is preserved as a failure, never a zero value.
    Unknown/legacy ABI shapes cannot be certified by this adapter.
    """
    evidence, failures = [], []
    # Matching Integral getters do not authenticate a fork's pricing math.
    # No deployed Algebra implementation profile is verified by this exporter.
    issues = ["unverified_algebra_integral_pricing_implementation"]
    dependencies, activity = [], []
    state = {
        "adapter": "algebra_integral",
        "adapter_source_commit": "1ff43e11407872f7c09b001cdeee1a59d2c334ec",
        "block_number": ctx.block_number, "block_hash": ctx.block_hash,
        "block_timestamp": ctx.block_timestamp,
        "raw_reads": evidence, "failed_calls": failures,
    }

    def _algebra_finish():
        return {
            "state": state,
            "coverage": {"complete": not issues, "unresolved": issues, "scope": "local_swap_quote"},
            "dependencies": dependencies,
            "activity_dependencies": list(dict.fromkeys(activity)),
        }

    address = pool.get("address")
    if not isinstance(address, str) or len(address) != 42 or not address.startswith("0x"):
        _algebra_note(issues, "Missing or invalid Algebra pool address")
        return _algebra_finish()
    try:
        int(address[2:], 16)
    except ValueError:
        _algebra_note(issues, "Invalid hexadecimal Algebra pool address")
        return _algebra_finish()
    address = address.lower()
    activity.append(address)
    core = _algebra_read_many(ctx, [
        ("safe_amm_state", address, "safelyGetStateOfAMM()", (),
         ("uint160", "int24", "uint16", "uint8", "uint128", "int24", "int24")),
        ("global_state", address, "globalState()", (),
         ("uint160", "int24", "uint16", "uint8", "uint16", "bool")),
    ], evidence, failures, issues)
    safe, global_state = core["safe_amm_state"], core["global_state"]
    if safe is None or global_state is None:
        state["abi_compatibility"] = "unsupported_or_unreadable"
        _algebra_note(issues, "Algebra Integral ABI could not be established; legacy/unknown variants are unsupported")
        return _algebra_finish()
    state["abi_compatibility"] = "integral_static_interfaces"
    state.update({
        "initialized": safe[0] != 0, "sqrt_price_x96": safe[0],
        "tick": safe[1], "liquidity": safe[4],
        "next_tick": safe[5], "previous_tick": safe[6],
        "unlocked": global_state[5],
        "fee": {"denominator": 1000000, "last_fee": safe[2],
                "plugin_config": safe[3], "community_fee": global_state[4],
                "community_fee_denominator": 1000},
    })
    if safe[:4] != global_state[:4]:
        _algebra_note(issues, "Safe AMM state and globalState disagree at the pinned block")
    if not global_state[5]:
        _algebra_note(issues, "Pool reentrancy lock is engaged in the captured state")
    if not _algebra_MIN_TICK <= safe[1] <= _algebra_MAX_TICK:
        _algebra_note(issues, "Global tick is outside the supported Integral domain")

    specs = [
        ("token0", "token0()", ("address",)),
        ("token1", "token1()", ("address",)),
        ("tick_spacing", "tickSpacing()", ("int24",)),
        ("current_fee", "fee()", ("uint16",)),
        ("plugin", "plugin()", ("address",)),
        ("community_vault", "communityVault()", ("address",)),
        ("tracked_reserves", "getReserves()", ("uint128", "uint128")),
        ("community_fee_pending", "getCommunityFeePending()", ("uint128", "uint128")),
        ("plugin_fee_pending", "getPluginFeePending()", ("uint128", "uint128")),
        ("last_fee_transfer_timestamp", "lastFeeTransferTimestamp()", ("uint32",)),
        ("total_fee_growth0_x128", "totalFeeGrowth0Token()", ("uint256",)),
        ("total_fee_growth1_x128", "totalFeeGrowth1Token()", ("uint256",)),
    ]
    extra = _algebra_read_many(ctx, [
        (name, address, signature, (), types) for name, signature, types in specs
    ], evidence, failures, issues)
    for name, _, _ in specs:
        result = extra[name]
        value = None if result is None else result[0] if len(result) == 1 else result
        if name == "current_fee":
            state["fee"][name] = value
        else:
            state[name] = value
    if state["tick_spacing"] is not None and state["tick_spacing"] <= 0:
        _algebra_note(issues, "Nonpositive Integral tick spacing")

    token0, token1 = state["token0"], state["token1"]
    state["token_order"] = [token0, token1]
    if token0 is not None and token1 is not None:
        if token0 == token1 or _algebra_ZERO_ADDRESS in (token0, token1):
            _algebra_note(issues, "Invalid Algebra token pair")
        balances = _algebra_read_many(ctx, [
            ("actual_balance0", token0, "balanceOf(address)", (address,), ("uint256",)),
            ("actual_balance1", token1, "balanceOf(address)", (address,), ("uint256",)),
        ], evidence, failures, issues)
        state["actual_token_balances"] = [
            None if balances[name] is None else balances[name][0]
            for name in ("actual_balance0", "actual_balance1")
        ]
        expected = []
        for token in pool.get("tokens", []):
            candidate = token if isinstance(token, str) else token.get("address") if isinstance(token, dict) else None
            if isinstance(candidate, str):
                expected.append(candidate.lower())
        if len(expected) == 2 and expected != [token0, token1]:
            _algebra_note(issues, "Discovered token order differs from the pool's token0/token1 getters")

    tick_state, tick_issues = _algebra_capture_ticks(ctx, address, safe, evidence, failures)
    state.update(tick_state)
    for issue in tick_issues:
        _algebra_note(issues, issue)

    plugin = state["plugin"]
    if plugin and plugin != _algebra_ZERO_ADDRESS:
        activity.append(plugin)
        dependency = {
            "address": plugin, "role": "algebra_plugin", "storage_complete": False,
            "code_reference": {"address": plugin, "block_hash": ctx.block_hash},
        }
        try:
            code = ctx.code(plugin)
            if not isinstance(code, str) or not code.startswith("0x") or len(code) % 2:
                raise ValueError("invalid runtime bytecode encoding")
            bytes.fromhex(code[2:])
            dependency["runtime_code"] = code
            if code == "0x":
                _algebra_note(issues, "Configured Algebra plugin has no runtime bytecode")
        except Exception as exc:
            _extra_raise_if_aborted(ctx, exc)
            dependency["code_error"] = type(exc).__name__
            _algebra_note(issues, "Algebra plugin runtime bytecode could not be captured")
        dependencies.append(dependency)
        _algebra_note(issues, "Algebra plugin storage and hook/fee execution dependencies are unresolved; fee() alone is insufficient")
    elif plugin == _algebra_ZERO_ADDRESS and safe[3] != 0:
        _algebra_note(issues, "Algebra plugin configuration is enabled with a zero plugin address")
    elif plugin == _algebra_ZERO_ADDRESS and state["fee"]["current_fee"] is not None:
        if state["fee"]["current_fee"] != safe[2]:
            _algebra_note(issues, "Static pool fee() differs from the captured last fee")
    return _algebra_finish()

EXTRA_SOURCES += ALGEBRA_SOURCES


# Launch venues are separate from the AMMs into which they later graduate.

LAUNCH_SOURCES = (
    "https://docs.ponsfamily.com/v2",
    "https://github.com/ponsdotdev/pons-labs",
    "https://raw.githubusercontent.com/ponsdotdev/pons-labs/main/contractsV2/src/v2/PonsV2BondingCurve.sol",
    "https://docs.flap.sh/flap/developers/deployed-contract-addresses",
    "https://docs.flap.sh/flap/developers/wallet-and-terminal-and-bot-developers/index-token-created-events",
    "https://docs.flap.sh/flap/developers/wallet-and-terminal-and-bot-developers/inspect-a-token",
    "https://github.com/flap-sh/FlapVaultExample/blob/main/src/flap/IPortal.sol",
)
PONS_V2_FACTORY = "0x7ed598bcef8bd9edd8c97a195c6d13f40801ec7e"
PONS_V2_HOOK = "0xe5e702641ea86f4ae6cc3cdaed2b886f976be044"
FLAP_PORTAL = "0x26605f322f7ff986f381bb9a6e3f5dab0beaeb09"
_LAUNCH_ZERO = "0x" + "00" * 20
PONS_LAUNCHED_SIGNATURE = "TokenLaunched(address,address,address,address,uint256,uint256)"
FLAP_CREATED_SIGNATURE = "TokenCreated(uint256,address,uint256,address,string,string,string)"
LAUNCH_DISCOVERY_COVERAGE = {
    "method": "global_creation_topic_scan",
    "signatures": [PONS_LAUNCHED_SIGNATURE, FLAP_CREATED_SIGNATURE],
    "families": ["pons_curve", "flap_curve"],
    "all_launch_protocols_complete": False,
    "state_limitations": [
        "Pons opening tax can depend on recipient exemptions; no universal exemption map is inferred.",
        "Flap fees, origin quotas, token taxes and extensions need execution-specific state.",
        "An unfamiliar emitter/version remains a candidate, not a verified pricing implementation.",
    ],
}


def _launch_decode(raw, fields):
    try:
        data = _discovery_hex(raw, len(fields) * 32, "launch ABI result")
        return {name: _discovery_abi_word(data[i * 32:(i + 1) * 32], typ)
                for i, (name, typ) in enumerate(fields)}
    except (ValueError, TypeError) as exc:
        raise CaptureError("Invalid launch ABI result: " + str(exc)) from exc


def _launch_scalar(raw, typ="uint256"):
    return _launch_decode(raw, (("value", typ),))["value"]


def decode_launch_creation(log):
    """Pure decoder for the two documented creation events, including Flap tails."""
    emitter = "0x" + _discovery_hex(log.get("address"), 20, "launch emitter").hex()
    topics = log.get("topics")
    if not isinstance(topics, list) or not topics:
        raise CaptureError("Launch creation has no signature topic")
    topic_words = [_discovery_hex(x, 32, "launch event topic") for x in topics]
    pons_topic = keccak256(PONS_LAUNCHED_SIGNATURE.encode())
    flap_topic = keccak256(FLAP_CREATED_SIGNATURE.encode())
    parameters = {}
    if topic_words[0] == pons_topic:
        if len(topic_words) != 4:
            raise CaptureError("Pons TokenLaunched must have three indexed arguments")
        token = _discovery_abi_word(topic_words[1], "address")
        curve = _discovery_abi_word(topic_words[2], "address")
        parameters["deployer"] = _discovery_abi_word(topic_words[3], "address")
        values = _launch_decode(log.get("data"), (("pair_token", "address"),
                               ("launch_config_id", "uint256"), ("graduation_threshold", "uint256")))
        if token == _LAUNCH_ZERO or curve == _LAUNCH_ZERO or token == values["pair_token"]:
            raise CaptureError("Pons creation has invalid token/curve identities")
        parameters.update(values)
        parameters["launch_token"] = token
        return {"family": "pons_curve", "address": curve, "pool_key": curve,
                "factory": emitter, "tokens": [token, values["pair_token"]],
                "parameters": parameters, "creation": log,
                "discovery": {"method": "global_creation_topic_scan",
                              "event_signature": PONS_LAUNCHED_SIGNATURE,
                              "embedded_seed": emitter == PONS_V2_FACTORY,
                              "implementation_validated": False}}
    if topic_words[0] != flap_topic:
        raise CaptureError("Unknown launch creation signature")
    if len(topic_words) != 1:
        raise CaptureError("Flap TokenCreated has no indexed arguments")
    data = _discovery_hex(log.get("data"), label="Flap creation data")
    if len(data) < 224 or len(data) % 32:
        raise CaptureError("Invalid Flap TokenCreated dynamic ABI size")
    head = [data[i * 32:(i + 1) * 32] for i in range(7)]
    token = _discovery_abi_word(head[3], "address")
    if token == _LAUNCH_ZERO:
        raise CaptureError("Flap creation token is zero")
    parameters = {"launch_token": token,
                  "created_timestamp": _discovery_abi_word(head[0], "uint256"),
                  "creator": _discovery_abi_word(head[1], "address"),
                  "nonce": _discovery_abi_word(head[2], "uint256"),
                  "quote_token_pending_pinned_getter": True}
    cursor = 224
    for i, name in enumerate(("name", "symbol", "meta"), 4):
        offset = int.from_bytes(head[i], "big")
        if offset != cursor or offset + 32 > len(data):
            raise CaptureError("Noncanonical or out-of-bounds Flap string offset")
        length = int.from_bytes(data[offset:offset + 32], "big")
        padded_length = ((length + 31) // 32) * 32
        end = offset + 32 + padded_length
        if end > len(data):
            raise CaptureError("Flap creation string extends beyond event data")
        value = data[offset + 32:offset + 32 + length]
        if any(data[offset + 32 + length:end]):
            raise CaptureError("Nonzero Flap dynamic-string padding")
        # Solidity strings are not guaranteed to contain valid UTF-8. Original
        # bytes remain in creation.data; bad metadata must not hide the token.
        parameters["creation_" + name] = value.decode("utf-8", errors="replace")
        cursor = end
    if cursor != len(data):
        raise CaptureError("Trailing bytes in Flap TokenCreated")
    return {"family": "flap_curve", "address": emitter, "pool_key": token,
            "factory": emitter, "tokens": [token], "parameters": parameters,
            "creation": log,
            "discovery": {"method": "global_creation_topic_scan",
                          "event_signature": FLAP_CREATED_SIGNATURE,
                          "embedded_seed": emitter == FLAP_PORTAL,
                          "implementation_validated": False}}




_PONS_LAUNCH_FIELDS = (
    ("token", "address"), ("curve", "address"), ("deployer", "address"),
    ("creator_fee_recipient", "address"), ("pair_token", "address"),
    ("graduation_threshold", "uint256"), ("pool_fee", "uint24"),
    ("tick_spacing", "int24"), ("creator_tax_bps", "uint16"),
    ("buyback_enabled", "bool"), ("phase", "uint8"),
    ("swept_quote", "uint256"), ("swept_tokens", "uint256"),
    ("swept_at", "uint256"), ("exists", "bool"),
)


def capture_pons_curve(ctx, pool):
    """Capture actual Pons pregraduation state without pretending it is v2/v4.

    Recipient-specific opening tax prevents a universally reusable exact quote
    until its exemption state or an explicit quote recipient is supplied.
    Required getter failures raise; optional API/version differences are retained.
    """
    curve = pool["address"].lower()
    factory = pool["factory"].lower()
    token = pool.get("parameters", {}).get("launch_token", pool["tokens"][0]).lower()
    raw = {"getLaunchedToken": ctx.call(factory, "getLaunchedToken(address)", (token,))}
    launch = _launch_decode(raw["getLaunchedToken"], _PONS_LAUNCH_FIELDS)
    if not launch["exists"] or launch["token"] != token or launch["curve"] != curve:
        raise CaptureError("Pons launch record does not authenticate token and curve")
    if launch["phase"] > 3:
        raise CaptureError("Unknown Pons launch phase")
    quote = launch["pair_token"]
    if pool.get("tokens") != [token, quote]:
        raise CaptureError("Pons creation and launch record disagree on quote asset")
    scalar_specs = (
        ("real_quote_reserve", "realQuoteReserve()", "uint256"),
        ("phantom_quote", "phantomQuote()", "uint256"),
        ("sellable_tokens", "sellableTokens()", "uint256"),
        ("reserved_tokens", "reservedTokens()", "uint256"),
        ("ready_to_graduate", "readyToGraduate()", "bool"),
        ("graduated", "graduated()", "bool"),
        ("fee_bps", "feeBps()", "uint256"),
        ("creator_tax_bps", "creatorTaxBps()", "uint256"),
        ("graduation_threshold", "graduationThreshold()", "uint256"),
        ("factory", "factory()", "address"),
        ("pair_token", "pairToken()", "address"),
        ("quote_fee_balance", "quoteFeeBalance()", "uint256"),
        ("creator_tax_balance", "creatorTaxBalance()", "uint256"),
        ("buyback_enabled", "buybackEnabled()", "bool"),
    )
    replies = ctx.calls([(curve, "getReserves()", ())]
                        + [(curve, signature, ()) for _, signature, _ in scalar_specs])
    if len(replies) != len(scalar_specs) + 1:
        raise CaptureError("Missing Pons state RPC results")
    raw["getReserves"] = replies[0]
    state = _launch_decode(replies[0], (("quote_reserve", "uint256"), ("token_reserve", "uint256")))
    for (name, signature, typ), value in zip(scalar_specs, replies[1:]):
        raw[signature] = value
        state[name] = _launch_scalar(value, typ)
    if state["factory"] != factory or state["pair_token"] != quote:
        raise CaptureError("Pons curve getters disagree with the launch factory")
    if state["graduation_threshold"] != launch["graduation_threshold"] or state["creator_tax_bps"] != launch["creator_tax_bps"]:
        raise CaptureError("Pons curve immutable economics disagree with the launch record")
    if state["quote_reserve"] != state["real_quote_reserve"] + state["phantom_quote"]:
        raise CaptureError("Pons real and virtual quote reserves do not reconcile")
    if state["sellable_tokens"] > state["token_reserve"]:
        raise CaptureError("Pons sellable supply exceeds its token reserve")
    if state["fee_bps"] + state["creator_tax_bps"] >= 10000:
        raise CaptureError("Pons base fee and creator tax leave no valid quote input")
    raw["token_balance"] = ctx.call(token, "balanceOf(address)", (curve,))
    token_balance = _launch_scalar(raw["token_balance"])
    if quote == _LAUNCH_ZERO:
        balance_key = (MC3_ADDRESS, 'getEthBalance(address)', (curve,))
        cached_balance = ctx._call_cache.get(balance_key)
        raw["quote_balance"] = (hex(_single_word(cached_balance)) if cached_balance is not None
                                else ctx.raw("eth_getBalance", [curve, ctx.block_ref]))
        quote_balance = _discovery_quantity(raw["quote_balance"], "curve native balance")
    else:
        raw["quote_balance"] = ctx.call(quote, "balanceOf(address)", (curve,))
        quote_balance = _launch_scalar(raw["quote_balance"])
    unresolved = []
    if factory != PONS_V2_FACTORY:
        unresolved.append("undocumented_pons_factory_or_curve_version")
    recipient = getattr(ctx, "quote_recipient", None)
    probe_recipient = recipient or _LAUNCH_ZERO
    raw["currentSnipeTaxBps"] = ctx.try_call(curve, "currentSnipeTaxBps(address)", (probe_recipient,))
    snipe_bps = None if raw["currentSnipeTaxBps"] is None else _launch_scalar(raw["currentSnipeTaxBps"])
    if snipe_bps is None:
        unresolved.append("opening_tax_API_or_historical_curve_version_unresolved")
    elif snipe_bps > 10000:
        raise CaptureError("Pons opening tax exceeds the documented basis-point range")
    phase = launch["phase"]
    buy_enabled = phase == 0 and not state["graduated"] and state["sellable_tokens"] > 0
    sell_enabled = phase == 0 and not state["graduated"] and not state["ready_to_graduate"]
    if recipient is None and buy_enabled:
        unresolved.append("recipient_specific_opening_tax_exemptions_not_captured")
    state.update({
        "model": "pons_v2_bonding_curve",
        "launch": launch,
        "quote_asset": quote,
        "launch_token": token,
        "balances": {"quote": quote_balance, "token": token_balance},
        "fee_denominator": 10000,
        "opening_tax": {"queried_recipient": probe_recipient, "raw_bps": snipe_bps,
                        "recipient_is_explicit_quote_context": recipient is not None,
                        "generic_recipient_exemptions_complete": False},
        "trading": {"buy_enabled": buy_enabled, "sell_enabled": sell_enabled,
                    "closed_on_this_curve": not buy_enabled and not sell_enabled},
        "quote_rules": {"fee_asset": "quote", "buy_fee_side": "input", "sell_fee_side": "output",
                        "buy_limit": "sellable_tokens", "fee_components_round_separately": True,
                        "clamped_buy_reprices_and_refunds": True,
                        "graduation_may_change_venue_in_the_same_transaction": True},
        "pool_code_hash": None, "factory_code_hash": ctx.codehash(factory),
        "runtime_independently_matched_to_source": False,
        "raw_calls": raw,
    })
    pool["tokens"] = [token, quote]
    return {"state": state,
            "coverage": {"complete": not unresolved, "scope": "local_swap_quote_at_captured_block_context",
                         "unresolved": unresolved,
                         "assumptions": ["documented_pons_curve_version", "ordinary_erc20_transfers"],
                         "source": LAUNCH_SOURCES[:3]},
            "dependencies": [],
            "activity_dependencies": [factory, token] + ([] if quote == _LAUNCH_ZERO else [quote])}



def _flap_raise_fatal_rpc(ctx, exc):
    rpc = getattr(ctx, "rpc", None)
    abort = getattr(rpc, "abort", None)
    if abort is not None and abort.is_set():
        raise exc
    if hasattr(exc, "is_revert") and hasattr(exc, "method") and not exc.is_revert:
        raise exc


# Flap interfaces capture state; no trading fee or complete local simulator is inferred.

FLAP_LAUNCH_SOURCES = [
    "https://docs.flap.sh/flap/developers/deployed-contract-addresses",
    "https://docs.flap.sh/flap/developers/wallet-and-terminal-and-bot-developers/inspect-a-token",
    "https://docs.flap.sh/flap/developers/wallet-and-terminal-and-bot-developers/index-token-created-events",
    "https://docs.flap.sh/flap/developers/token-launcher-developers/robinhood-integration-guide",
    "https://docs.flap.sh/flap/developers/wallet-and-terminal-and-bot-developers/trade-tokens",
    "https://docs.flap.sh/flap/developers/preview/recent-release/v5.14.16-buy-quota",
    "https://github.com/flap-sh/FlapVaultExample/blob/main/src/flap/IPortal.sol",
]

_FLAP_ZERO = "0x" + "00" * 20
_FLAP_PORTAL = "0x26605f322f7ff986f381bb9a6e3f5dab0beaeb09"
_FLAP_STATUSES = ("invalid", "tradable", "in_duel", "killed", "dex", "staged")
_FLAP_V7_FIELDS = (
    ("status", "uint8"), ("reserve", "uint256"),
    ("circulating_supply", "uint256"), ("price", "uint256"),
    ("token_version", "uint8"), ("r", "uint256"),
    ("h", "uint256"), ("k", "uint256"),
    ("dex_supply_threshold", "uint256"), ("quote_token", "address"),
    ("native_to_quote_swap_enabled", "bool"), ("extension_id", "bytes32"),
    ("tax_rate", "uint256"), ("migrated_pool", "address"),
    ("progress", "uint256"), ("lp_fee_profile", "uint8"), ("dex_id", "uint8"),
)


def _flap_address(value):
    if (not isinstance(value, str) or len(value) != 42 or
            not value.startswith("0x") or
            any(c not in "0123456789abcdefABCDEF" for c in value[2:])):
        raise CaptureError("Flap identity is not a canonical 20-byte address")
    return value.lower()


def _flap_decode_static(raw, fields):
    if (not isinstance(raw, str) or not raw.startswith("0x") or
            len(raw) != 2 + 64 * len(fields) or
            any(c not in "0123456789abcdefABCDEF" for c in raw[2:])):
        raise CaptureError("Flap getter returned an invalid static ABI length or encoding")
    values = {}
    for i, (name, typ) in enumerate(fields):
        text = raw[2 + 64 * i:2 + 64 * (i + 1)]
        word = int(text, 16)
        if typ == "address":
            if word >= (1 << 160):
                raise CaptureError("Flap getter returned noncanonical address padding")
            value = "0x" + text[-40:].lower()
        elif typ == "bool":
            if word not in (0, 1):
                raise CaptureError("Flap getter returned a noncanonical bool")
            value = bool(word)
        elif typ == "bytes32":
            value = "0x" + text.lower()
        elif typ.startswith("uint"):
            if word >= (1 << int(typ[4:])):
                raise CaptureError("Flap getter returned a noncanonical integer width")
            value = word
        else:
            raise CaptureError("Unsupported Flap ABI field type")
        values[name] = value
    return values


def capture_flap_curve(ctx, pool):
    """Capture Flap V7 data and optional quote configuration/quota at ctx's block.

    All integers stay exact Python ints for the exporter's lossless serializer.
    Unsupported, malformed and reverted reads remain explicit evidence; no
    failed call is interpreted as a zero reserve, zero tax or unlimited quota.
    """
    prepared_v7 = pool.pop("_flap_token_v7_cache", None)
    reads, failures, dependencies, activity = [], [], [], []
    unresolved = [
        "Flap per-token fee-profile and caller fee-exemption semantics are not captured; no exact trading fee is inferred.",
        "Flap portal proxy implementation and local swap execution semantics have not been verified at the captured block.",
    ]
    state = {
        "model": "flap_bonding_curve", "adapter": "flap_getTokenV7_capture_v1",
        "block_number": ctx.block_number, "block_hash": ctx.block_hash,
        "block_timestamp": ctx.block_timestamp,
        "sources": list(FLAP_LAUNCH_SOURCES), "raw_reads": reads,
        "failed_calls": failures, "core_state_captured": False,
        "local_simulation_supported": False,
    }

    def finish():
        return {
            "state": state,
            "coverage": {"complete": False, "scope": "local_swap_quote", "unresolved": unresolved},
            "dependencies": dependencies,
            "activity_dependencies": list(dict.fromkeys(activity)),
        }

    def read(signature, args, fields, *, optional=False):
        record = {"address": portal, "signature": signature,
                  "args": list(args), "raw": None, "optional": optional}
        reads.append(record)
        try:
            if (signature == "getTokenV7(address)" and prepared_v7 is not None
                    and prepared_v7.get("block_hash") == ctx.block_hash
                    and prepared_v7.get("portal") == portal
                    and prepared_v7.get("token") == args[0]):
                raw = prepared_v7["raw"]
                record["read_source"] = "pinned_prepruning_identity_capture"
            else:
                raw = (ctx.try_call(portal, signature, args) if optional
                       else ctx.call(portal, signature, args))
            record["raw"] = raw
            if raw is None or raw == "0x":
                record["error"] = "reverted_or_empty_return"
                failures.append(dict(record))
                return None
            return _flap_decode_static(raw, fields)
        except Exception as exc:
            _flap_raise_fatal_rpc(ctx, exc)
            # Do not copy RPC exception text, which may contain credentials.
            record["error"] = "read_or_decode_failed:" + type(exc).__name__
            failures.append(dict(record))
            return None

    try:
        portal = _flap_address(pool["address"])
        parameters = pool.get("parameters") or {}
        identity = parameters.get("launch_token") or pool.get("pool_key")
        if isinstance(identity, dict):
            identity = identity.get("token") or identity.get("launch_token")
        token = _flap_address(identity)
        if token == _FLAP_ZERO:
            raise CaptureError("A Flap launch token cannot be the native asset")
    except Exception as exc:
        unresolved.append("Invalid Flap portal/token identity: " + type(exc).__name__)
        return finish()

    state.update(portal=portal, launch_token=token,
                 documented_robinhood_portal=portal == _FLAP_PORTAL)
    activity.extend([portal, token])
    if portal != _FLAP_PORTAL:
        unresolved.append("Creation emitter is not the documented Robinhood Flap portal; its identity is unverified.")

    core = read("getTokenV7(address)", (token,), _FLAP_V7_FIELDS)
    if core is None:
        unresolved.append("getTokenV7 did not return its exact documented 17-word tuple; core curve state is unavailable.")
        return finish()
    # Enum ABI words are uint8. Preserve an unfamiliar version/status rather
    # than incorrectly mapping it to a known implementation or an inactive pool.
    status = core["status"]
    phase = _FLAP_STATUSES[status] if status < len(_FLAP_STATUSES) else "unknown"
    if phase == "unknown":
        unresolved.append("An unknown Flap token-status enum value cannot be classified.")
    for field, maximum in (("lp_fee_profile", 2), ("dex_id", 2)):
        if core[field] > maximum:
            unresolved.append("An unknown Flap " + field + " enum value is retained without interpretation.")
    quote = core["quote_token"]
    if quote == token:
        unresolved.append("Flap state returned identical launch and quote token addresses.")
    else:
        pool["tokens"] = sorted([token, quote], key=lambda item: int(item, 16))
    activity.append(quote)
    state.update(core_state_captured=True, token_state_v7=core, phase=phase,
                 is_pregraduation=phase == "tradable", is_migrated=phase == "dex",
                 reserve=core["reserve"], circulating_supply=core["circulating_supply"],
                 price=core["price"], curve_parameters={name: core[name] for name in ("r", "h", "k")},
                 quote_token=quote, quote_is_native=quote == _FLAP_ZERO,
                 tax={"v7_rate_bps": core["tax_rate"], "buy_rate_bps": None,
                      "sell_rate_bps": None, "asymmetric_rates_resolved": False},
                 extension={"id": core["extension_id"], "address": None})
    if phase != "tradable":
        unresolved.append("The captured launch phase is " + phase + "; a tradable bonding-curve edge is not established.")
    if core["extension_id"] != "0x" + "00" * 32:
        unresolved.append("The enabled Flap extension address, state and trade callbacks are not captured.")
    if core["tax_rate"] or core["token_version"] >= 4:
        unresolved.append("V7 exposes one compatibility tax rate; asymmetric buy/sell taxes and current token/processor behavior require separate capture.")
    if core["migrated_pool"] != _FLAP_ZERO:
        activity.append(core["migrated_pool"])
        dependencies.append({"address": core["migrated_pool"], "role": "flap_migration_destination",
                             "pool_identity_verified": False})

    quota = read("maxBuyPerOrigin(address)", (token,),
                 (("bps", "uint16"), ("max_buy_amount", "uint256")), optional=True)
    state["buy_quota"] = {"configuration": quota, "origin": None,
                          "bought": None, "remaining": None,
                          "source_status": "official_preview_unreviewed"}
    if quota is None:
        unresolved.append("Buy-quota configuration is unreadable; unlimited buying must not be assumed.")
    elif quota["bps"] or quota["max_buy_amount"]:
        unresolved.append("Per-tx.origin buy quota is configured, but origin-specific cumulative usage is not captured.")
    if quota is not None and bool(quota["bps"]) != bool(quota["max_buy_amount"]):
        unresolved.append("Buy-quota bps and absolute cap disagree about whether a cap is enabled.")

    config = read("getQuoteTokenConfiguration(address)", (quote,), (
        ("enabled", "uint8"), ("default_curve", "uint8"),
        ("alternative_curve", "uint8"), ("native_to_quote_swap_type", "uint8"),
        ("dex_id", "uint8")), optional=True)
    state["quote_token_configuration"] = config
    if config is None:
        unresolved.append("Quote-token configuration is unreadable at the captured block.")
    if core["native_to_quote_swap_enabled"] and quote != _FLAP_ZERO:
        unresolved.append("Native-to-quote conversion uses additional pools/router behavior that is not captured here.")

    for address, role in ((portal, "flap_portal"),):
        dependency = {"address": address, "role": role}
        dependencies.append(dependency)
        try:
            code_hash = ctx.codehash(address)
            dependency["runtime_code_hash"] = code_hash
            if code_hash == "0x" + keccak256(b"").hex():
                dependency["runtime_code_empty"] = True
                unresolved.append("No runtime code was found for " + role + " at the captured block.")
        except Exception as exc:
            _flap_raise_fatal_rpc(ctx, exc)
            dependency["read_error"] = type(exc).__name__
            unresolved.append("Runtime code hash is unavailable for " + role + ".")
    return finish()


def bulk_prepare_launch(ctx, pools):
    """Resolve Flap pairs in batches; return unresolved pools without dropping them.

    Only the pinned canonical portal implementation has been verified to make
    getTokenV7 independent of the forwarding caller. Other emitters use direct
    reads. Chunk-local call-cache entries are removed after normal preparation;
    the pool keeps its raw pinned V7 result for subsequent full state capture.
    """
    canonical, direct, failures = [], [], []
    started = last_progress = time.monotonic()
    done = 0

    def failed(pool, exc):
        _flap_raise_fatal_rpc(ctx, exc)
        pool['token_resolution_error'] = 'launch_pair_unresolved:' + type(exc).__name__
        failures.append(pool)

    for pool in pools:
        if pool.get('family') != 'flap_curve':
            continue
        try:
            portal = _flap_address(pool['address'])
            token = _flap_address(pool.get('parameters', {}).get('launch_token') or pool['pool_key'])
            (canonical if portal == FLAP_PORTAL else direct).append((pool, portal, token))
        except Exception as exc:
            failed(pool, exc)
    total = len(canonical) + len(direct) + len(failures)
    if canonical and getattr(ctx, '_multicall_enabled', True):
        implementation = '0xf9209bdb1e04aca3104d5c6eed12a034451bbd99'
        proxy_hash = '0xcecb292d9c022858199c9348abf0d5836f9ea4dab5cf03710e1dcf41fd9a4c35'
        implementation_hash = '0x7bab9b664c36a0eb6f420051e55f1008a3ec7902b99184a11cbfb18e31f5c77d'
        slot = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc'
        stored = ctx.raw('eth_getStorageAt', [FLAP_PORTAL, slot, ctx.block_ref])
        if (not _is_hex(stored) or len(stored) != 66
                or int(stored, 16) != int(implementation, 16)
                or ctx.codehash(FLAP_PORTAL) != proxy_hash
                or ctx.codehash(implementation) != implementation_hash):
            raise CaptureError('Canonical Flap portal implementation is not verified for bulk reads')
        with ctx._multicall_lock:
            code = ctx.code(MC3_ADDRESS)
            ctx._multicall_verified = (len(code) == 2 + MC3_RUNTIME_BYTES * 2
                and '0x' + keccak256(bytes.fromhex(code[2:])).hex() == MC3_RUNTIME_HASH)
            if not ctx._multicall_verified:
                raise CaptureError('Canonical Multicall3 runtime is not verified for bulk Flap reads')
        ctx._flap_caller_independent_verified = True
    else:
        direct.extend(canonical)
        canonical = []

    def progress(force=False):
        nonlocal last_progress
        now = time.monotonic()
        if force or now - last_progress >= 20:
            say(f'Launch pairs: {done:,}/{total:,}; unresolved {len(failures):,}; {now-started:.1f}s')
            last_progress = now

    def chunks():
        start = 0
        while start < len(canonical):
            size = min(512, max(1, int(getattr(ctx, '_multicall_batch', 512))))
            chunk = canonical[start:start + size]
            yield chunk
            start += len(chunk)

    def read_chunk(chunk):
        jobs = [(portal, 'getTokenV7(address)', (token,)) for _, portal, token in chunk]
        values = _mc3_chunk(ctx, jobs, allow_failure=True)
        if len(values) != len(jobs):
            raise CaptureError('Bulk Flap getter response count mismatch')
        return chunk, jobs, values

    done = len(failures)
    # RPC reads overlap; preparation and temporary cache updates stay serialized.
    for chunk, jobs, values in bounded_map(read_chunk, chunks(), 4):
        for (pool, portal, token), job, raw in zip(chunk, jobs, values):
            key = (portal, job[1], job[2])
            existed, previous = key in ctx._call_cache, ctx._call_cache.get(key)
            ctx._call_cache[key] = raw
            # Also retain unsuccessful status-zero/invalid return evidence so
            # full capture cannot mistake a failed pair read for an absent pool.
            pool['_flap_token_v7_cache'] = {'block_hash': ctx.block_hash, 'portal': portal,
                                           'token': token, 'raw': raw}
            try:
                prepare_launch_pool(ctx, pool)
            except Exception as exc:
                failed(pool, exc)
            finally:
                if existed:
                    ctx._call_cache[key] = previous
                else:
                    ctx._call_cache.pop(key, None)
            done += 1
        progress()

    def prepare_direct(item):
        pool = item[0]
        try:
            prepare_launch_pool(ctx, pool)
            return pool, None
        except Exception as exc:
            _flap_raise_fatal_rpc(ctx, exc)
            return pool, exc

    for pool, exc in bounded_map(prepare_direct, direct, 4):
        if exc is not None:
            failed(pool, exc)
        done += 1
        progress()
    ctx._flap_bulk_stats = {'candidates': total, 'resolved': total - len(failures),
        'unresolved': len(failures), 'batched': len(canonical), 'direct': len(direct),
        'seconds': time.monotonic() - started}
    if total:
        progress(force=True)
    return failures


def prepare_launch_pool(ctx, pool):
    """Resolve every launch token pair before any topology-based exclusion.

    Failure is deliberately propagated: the caller must disable preliminary
    topology pruning when any potentially relevant token pair is unresolved.
    The pinned V7 result is reused by full capture and removed before export.
    """
    if pool.get("family") != "flap_curve":
        return pool
    portal = _flap_address(pool["address"])
    token = _flap_address(pool.get("parameters", {}).get("launch_token") or pool["pool_key"])
    raw = ctx.call(portal, "getTokenV7(address)", (token,))
    state = _flap_decode_static(raw, _FLAP_V7_FIELDS)
    quote = state["quote_token"]
    if token == _FLAP_ZERO or token == quote or state["status"] == 0:
        raise CaptureError("Flap token pair could not be authenticated for preliminary pruning")
    pool["tokens"] = sorted([token, quote], key=lambda item: int(item, 16))
    pool.setdefault("parameters", {})["quote_token_pending_pinned_getter"] = False
    pool["_flap_token_v7_cache"] = {"block_hash": ctx.block_hash, "portal": portal,
                                    "token": token, "raw": raw}
    return pool


LAUNCH_CAPTURE_ADAPTERS = {"pons_curve": capture_pons_curve, "flap_curve": capture_flap_curve}
LAUNCH_SOURCES = tuple(dict.fromkeys(LAUNCH_SOURCES + tuple(FLAP_LAUNCH_SOURCES)))


# Block-N log attribution references validated receipts; it does not replay N.
# Singleton-manager activity is attributed by pool identity, never to every pool.

ACTIVITY_SOURCES = (
    "https://github.com/Uniswap/v2-core/blob/master/contracts/interfaces/IUniswapV2Pair.sol",
    "https://github.com/Uniswap/v3-core/blob/main/contracts/interfaces/pool/IUniswapV3PoolEvents.sol",
    "https://github.com/Uniswap/v4-core/blob/main/src/interfaces/IPoolManager.sol",
    "https://github.com/Uniswap/v4-core/blob/main/src/interfaces/IProtocolFees.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/Core.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/interfaces/ICore.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/types/poolState.sol",
    "https://github.com/EkuboProtocol/evm-contracts/blob/v3.2.0/src/types/poolBalanceUpdate.sol",
    "https://github.com/RamsesExchange/ramses-v3-contracts/blob/c97cde6b6b782b617f77a1d12f30f066189166cd/contracts/DLMM/interfaces/IDLMMPool.sol",
    "https://docs.ponsfamily.com/v2",
    "https://github.com/flap-sh/FlapVaultExample/blob/main/src/flap/IPortal.sol",
)


class ActivityIndex(dict):
    """Sparse mapping; .summary is JSON-serializable block-level metadata."""

    def __init__(self):
        super().__init__()
        self.summary = {}


def empty_pool_activity():
    """Return a fresh, compact activity record for a pool with no matched logs."""
    return {
        "swap_affected": False,
        "liquidity_affected": False,
        "possibly_changed": False,
        "dependency_touched": False,
        "swap_event_count": 0,
        "events": [],
        "dependency_events": [],
    }


# Compact static ABI descriptions: name:type, with @ for indexed arguments.
# Ekubo PoolKey is a static tuple and is flattened into its three ABI words.
_ACTIVITY_LAYOUTS = {
    "Swap(address,uint256,uint256,uint256,uint256,address)":
        ("ordinary", "sender:address@ amount0_in:uint256 amount1_in:uint256 amount0_out:uint256 amount1_out:uint256 recipient:address@"),
    "Sync(uint112,uint112)": ("ordinary", "reserve0:uint112 reserve1:uint112"),
    "Sync(uint256,uint256)": ("ordinary", "reserve0:uint256 reserve1:uint256"),
    "Mint(address,uint256,uint256)": ("ordinary", "sender:address@ amount0:uint256 amount1:uint256"),
    "Burn(address,uint256,uint256,address)":
        ("ordinary", "sender:address@ amount0:uint256 amount1:uint256 recipient:address@"),
    "Initialize(uint160,int24)": ("ordinary", "sqrt_price_x96:uint160 tick:int24"),
    "Swap(address,address,int256,int256,uint160,uint128,int24)":
        ("ordinary", "sender:address@ recipient:address@ amount0:int256 amount1:int256 sqrt_price_x96:uint160 liquidity:uint128 tick:int24"),
    "Swap(address,address,int256,int256,uint160,uint128,int24,uint128,uint128)":
        ("ordinary", "sender:address@ recipient:address@ amount0:int256 amount1:int256 sqrt_price_x96:uint160 liquidity:uint128 tick:int24 protocol_fee0:uint128 protocol_fee1:uint128"),
    "Mint(address,address,int24,int24,uint128,uint256,uint256)":
        ("ordinary", "sender:address owner:address@ tick_lower:int24@ tick_upper:int24@ liquidity:uint128 amount0:uint256 amount1:uint256"),
    "Mint(address,address,uint256,int24,int24,uint128,uint256,uint256)":
        ("ordinary", "sender:address owner:address@ position_index:uint256 tick_lower:int24@ tick_upper:int24@ liquidity:uint128 amount0:uint256 amount1:uint256"),
    "Burn(address,int24,int24,uint128,uint256,uint256)":
        ("ordinary", "owner:address@ tick_lower:int24@ tick_upper:int24@ liquidity:uint128 amount0:uint256 amount1:uint256"),
    "Collect(address,address,int24,int24,uint128,uint128)":
        ("ordinary", "owner:address@ recipient:address tick_lower:int24@ tick_upper:int24@ amount0:uint128 amount1:uint128"),
    "Flash(address,address,uint256,uint256,uint256,uint256)":
        ("ordinary", "sender:address@ recipient:address@ amount0:uint256 amount1:uint256 paid0:uint256 paid1:uint256"),
    "SetFeeProtocol(uint8,uint8,uint8,uint8)":
        ("ordinary", "fee_protocol0_old:uint8 fee_protocol1_old:uint8 fee_protocol0_new:uint8 fee_protocol1_new:uint8"),
    "CollectProtocol(address,address,uint128,uint128)":
        ("ordinary", "sender:address@ recipient:address@ amount0:uint128 amount1:uint128"),
    "IncreaseObservationCardinalityNext(uint16,uint16)":
        ("ordinary", "observation_cardinality_next_old:uint16 observation_cardinality_next_new:uint16"),
    "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)":
        ("v4", "native_pool_id:bytes32@ sender:address@ amount0:int128 amount1:int128 sqrt_price_x96:uint160 liquidity:uint128 tick:int24 fee_pips:uint24"),
    "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)":
        ("v4", "native_pool_id:bytes32@ sender:address@ tick_lower:int24 tick_upper:int24 liquidity_delta:int256 salt:bytes32"),
    "Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)":
        ("v4", "native_pool_id:bytes32@ token0:address@ token1:address@ configured_fee:uint24 tick_spacing:int24 hooks:address sqrt_price_x96:uint160 tick:int24"),
    "Donate(bytes32,address,uint256,uint256)":
        ("v4", "native_pool_id:bytes32@ sender:address@ amount0:uint256 amount1:uint256"),
    "ProtocolFeeUpdated(bytes32,uint24)":
        ("v4", "native_pool_id:bytes32@ protocol_fee:uint24"),
    "PoolInitialized(bytes32,(address,address,bytes32),int32,uint96)":
        ("ekubo", "native_pool_id:bytes32 token0:address token1:address config:bytes32 tick:int32 sqrt_ratio:uint96"),
    "PositionUpdated(address,bytes32,bytes32,int128,bytes32,bytes32)":
        ("ekubo", "locker:address native_pool_id:bytes32 position_id:bytes32 liquidity_delta:int128 balance_update:bytes32 state_after:bytes32"),
    "PositionFeesCollected(address,bytes32,bytes32,uint128,uint128)":
        ("ekubo", "locker:address native_pool_id:bytes32 position_id:bytes32 amount0:uint128 amount1:uint128"),
    "FeesAccumulated(bytes32,uint128,uint128)":
        ("ekubo", "native_pool_id:bytes32 amount0:uint128 amount1:uint128"),
    "Swap(address,address,uint24,bytes32,bytes32,uint24,bytes32,bytes32)":
        ("ordinary", "sender:address@ recipient:address@ bin_id:uint24 amounts_in:bytes32 amounts_out:bytes32 volatility_accumulator:uint24 total_fees:bytes32 protocol_fees:bytes32"),
    "DepositedToBins(address,address,uint256[],bytes32[])":
        ("ordinary", "sender:address@ recipient:address@ bin_ids:uint256[] amounts:bytes32[]"),
    "WithdrawnFromBins(address,address,uint256[],bytes32[])":
        ("ordinary", "sender:address@ recipient:address@ bin_ids:uint256[] amounts:bytes32[]"),
    "CompositionFees(address,uint24,bytes32,bytes32)":
        ("ordinary", "sender:address@ bin_id:uint24 total_fees:bytes32 protocol_fees:bytes32"),
    "CollectedProtocolFees(address,bytes32)":
        ("ordinary", "recipient:address@ protocol_fees:bytes32"),
    "StaticFeeParametersSet(address,uint16,uint16,uint16,uint16,uint24,uint16,uint24)":
        ("ordinary", "sender:address@ base_factor:uint16 filter_period:uint16 decay_period:uint16 reduction_factor:uint16 variable_fee_control:uint24 protocol_share:uint16 max_volatility_accumulator:uint24"),
    "HooksParametersSet(address,bytes32)":
        ("ordinary", "sender:address@ hooks_parameters:bytes32"),
    "FlashLoan(address,address,uint24,bytes32,bytes32,bytes32)":
        ("ordinary", "sender:address@ recipient:address@ bin_id:uint24 amounts:bytes32 total_fees:bytes32 protocol_fees:bytes32"),
    "OracleLengthIncreased(address,uint16)":
        ("ordinary", "sender:address@ oracle_length:uint16"),
    "ForcedDecay(address,uint24,uint24)":
        ("ordinary", "sender:address@ id_reference:uint24 volatility_reference:uint24"),
    "CurveBuy(address,address,uint256,uint256,uint256,uint256)":
        ("ordinary", "buyer:address@ recipient:address@ quote_in:uint256 tokens_out:uint256 fee:uint256 tax:uint256"),
    "CurveSell(address,address,uint256,uint256,uint256,uint256)":
        ("ordinary", "seller:address@ recipient:address@ tokens_in:uint256 quote_out:uint256 fee:uint256 tax:uint256"),
    "TokenBought(uint256,address,address,uint256,uint256,uint256,uint256)":
        ("flap_curve", "timestamp:uint256 token:address buyer:address token_amount:uint256 quote_amount:uint256 fee:uint256 post_price:uint256"),
    "TokenSold(uint256,address,address,uint256,uint256,uint256,uint256)":
        ("flap_curve", "timestamp:uint256 token:address seller:address token_amount:uint256 quote_amount:uint256 fee:uint256 post_price:uint256"),
    "LaunchedToDEX(address,address,uint256,uint256)":
        ("flap_curve", "token:address dex_pool:address token_amount:uint256 quote_amount:uint256"),
    "FlapTokenCirculatingSupplyChanged(address,uint256)":
        ("flap_curve", "token:address circulating_supply:uint256"),
    "TokenCurveSet(address,address,uint256)":
        ("flap_curve", "token:address curve:address curve_parameter:uint256"),
    "TokenCurveSetV2(address,uint256,uint256,uint256)":
        ("flap_curve", "token:address r:uint256 h:uint256 k:uint256"),
    "TokenDexSupplyThreshSet(address,uint256)":
        ("flap_curve", "token:address dex_supply_threshold:uint256"),
    "TokenVersionSet(address,uint8)":
        ("flap_curve", "token:address token_version:uint8"),
    "TokenQuoteSet(address,address)":
        ("flap_curve", "token:address quote_token:address"),
    "TokenMigratorSet(address,uint8)":
        ("flap_curve", "token:address migrator_type:uint8"),
    "TokenExtensionEnabled(address,bytes32,address,uint8)":
        ("flap_curve", "token:address extension_id:bytes32 extension_address:address extension_version:uint8"),
    "FlapTokenProgressChanged(address,uint256)":
        ("flap_curve", "token:address progress:uint256"),
    "FlapTokenTaxSet(address,uint256)":
        ("flap_curve", "token:address tax:uint256"),
    "FlapTokenAsymmetricTaxSet(address,uint256,uint256)":
        ("flap_curve", "token:address buy_tax:uint256 sell_tax:uint256"),
    "TaxOnBondingCurvePaid(address,uint256)":
        ("flap_curve", "token:address@ amount:uint256"),
    "TaxV2OnBondingCurvePaid(address,uint256)":
        ("flap_curve", "token:address@ amount:uint256"),
    "TaxTokenAddressesUpdated(address,address,address)":
        ("flap_curve", "token:address@ beneficiary:address fee_receiver:address"),
    "StuckTaxTokenRecovered(address,uint256,uint256)":
        ("flap_curve", "token:address@ amount_sent_to_token:uint256 amount_returned_to_splitter:uint256"),
    "BitFlagsChanged(uint256,uint256)":
        ("flap_global", "old_flags:uint256 new_flags:uint256"),
    "Transfer(address,address,uint256)":
        ("token", "sender:address@ recipient:address@ amount:uint256"),
    "Approval(address,address,uint256)":
        ("token", "owner:address@ spender:address@ amount:uint256"),
    "Deposit(address,uint256)": ("token", "recipient:address@ amount:uint256"),
    "Withdrawal(address,uint256)": ("token", "sender:address@ amount:uint256"),
}

# Filled with Ethereum Keccak-256 hashes; this is not hashlib.sha3_256.
_ACTIVITY_TOPICS = {'0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822': 'Swap(address,uint256,uint256,uint256,uint256,address)',
 '0x1c411e9a96e071241c2f21f7726b17ae89e3cab4c78be50e062b03a9fffbbad1': 'Sync(uint112,uint112)',
 '0xcf2aa50876cdfbb541206f89af0ee78d44a2abf8d328e37fa4917f982149848a': 'Sync(uint256,uint256)',
 '0x4c209b5fc8ad50758f13e2e1088ba56a560dff690a1c6fef26394f4c03821c4f': 'Mint(address,uint256,uint256)',
 '0xdccd412f0b1252819cb1fd330b93224ca42612892bb3f4f789976e6d81936496': 'Burn(address,uint256,uint256,address)',
 '0x98636036cb66a9c19a37435efc1e90142190214e8abeb821bdba3f2990dd4c95': 'Initialize(uint160,int24)',
 '0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67': 'Swap(address,address,int256,int256,uint160,uint128,int24)',
 '0x19b47279256b2a23a1665c810c8d55a1758940ee09377d4f8d26497a3577dc83': 'Swap(address,address,int256,int256,uint160,uint128,int24,uint128,uint128)',
 '0x7a53080ba414158be7ec69b987b5fb7d07dee101fe85488f0853ae16239d0bde': 'Mint(address,address,int24,int24,uint128,uint256,uint256)',
 '0xd78218c0d304e8893cb3200abe394bbc8d5b7804d9c51f236df9fdcf481d02d3': 'Mint(address,address,uint256,int24,int24,uint128,uint256,uint256)',
 '0x0c396cd989a39f4459b5fa1aed6a9a8dcdbc45908acfd67e028cd568da98982c': 'Burn(address,int24,int24,uint128,uint256,uint256)',
 '0x70935338e69775456a85ddef226c395fb668b63fa0115f5f20610b388e6ca9c0': 'Collect(address,address,int24,int24,uint128,uint128)',
 '0xbdbdb71d7860376ba52b25a5028beea23581364a40522f6bcfb86bb1f2dca633': 'Flash(address,address,uint256,uint256,uint256,uint256)',
 '0x973d8d92bb299f4af6ce49b52a8adb85ae46b9f214c4c4fc06ac77401237b133': 'SetFeeProtocol(uint8,uint8,uint8,uint8)',
 '0x596b573906218d3411850b26a6b437d6c4522fdb43d2d2386263f86d50b8b151': 'CollectProtocol(address,address,uint128,uint128)',
 '0xac49e518f90a358f652e4400164f05a5d8f7e35e7747279bc3a93dbf584e125a': 'IncreaseObservationCardinalityNext(uint16,uint16)',
 '0x40e9cecb9f5f1f1c5b9c97dec2917b7ee92e57ba5563708daca94dd84ad7112f': 'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)',
 '0xf208f4912782fd25c7f114ca3723a2d5dd6f3bcc3ac8db5af63baa85f711d5ec': 'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)',
 '0xdd466e674ea557f56295e2d0218a125ea4b4f0f6f3307b95f85e6110838d6438': 'Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)',
 '0x29ef05caaff9404b7cb6d1c0e9bbae9eaa7ab2541feba1a9c4248594c08156cb': 'Donate(bytes32,address,uint256,uint256)',
 '0xe9c42593e71f84403b84352cd168d693e2c9fcd1fdbcc3feb21d92b43e6696f9': 'ProtocolFeeUpdated(bytes32,uint24)',
 '0x5e4688b340694b7c7fd30047fd082117dc46e32acfbf81a44bb1fac0ae65154d': 'PoolInitialized(bytes32,(address,address,bytes32),int32,uint96)',
 '0x704b3ab4a76158ad4d66625a2a43be81edbffd24630e8fde5174e97035370a07': 'PositionUpdated(address,bytes32,bytes32,int128,bytes32,bytes32)',
 '0xd76ec32fbc3f07c70828b4f94343ee73279d0e8d4d2f28b018a4e67f37497753': 'PositionFeesCollected(address,bytes32,bytes32,uint128,uint128)',
 '0xf7e050d866774820d81a86ca676f3afe7bc72603ee893f82e99c08fbde39af6c': 'FeesAccumulated(bytes32,uint128,uint128)',
 '0xad7d6f97abf51ce18e17a38f4d70e975be9c0708474987bb3e26ad21bd93ca70': 'Swap(address,address,uint24,bytes32,bytes32,uint24,bytes32,bytes32)',
 '0x87f1f9dcf5e8089a3e00811b6a008d8f30293a3da878cb1fe8c90ca376402f8a': 'DepositedToBins(address,address,uint256[],bytes32[])',
 '0xa32e146844d6144a22e94c586715a1317d58a8aa3581ec33d040113ddcb24350': 'WithdrawnFromBins(address,address,uint256[],bytes32[])',
 '0x3f0b46725027bb418b2005f4683538eccdbcdf1de2b8649a29dbd9c507d16ff4': 'CompositionFees(address,uint24,bytes32,bytes32)',
 '0x3f41a5ddc53701cc7db577ade4f1fca9838a8ec0b5ea50b9f0f5d17bc4554e32': 'CollectedProtocolFees(address,bytes32)',
 '0xd09e5ddc721ff14c5c1e66a305cbba1fd70b82c5232bc391aad6f55e62e4b046': 'StaticFeeParametersSet(address,uint16,uint16,uint16,uint16,uint24,uint16,uint24)',
 '0x4d24d81a1a6e09c37497747b4c9d67d858ce80438b54df0fa361a24dc742d934': 'HooksParametersSet(address,bytes32)',
 '0xd126bd9d94daca8e55ffd8283fac05394aec8326c6b1639e1e8a445fbe8bbc7d': 'FlashLoan(address,address,uint24,bytes32,bytes32,bytes32)',
 '0xc975541e72d695746a43ba65745d79963a23082637c8f4609354d9bcf70194d6': 'OracleLengthIncreased(address,uint16)',
 '0x282afaeeae84c1d85ad1424a3aa2ddbedaeefca3b1e53d889d15265fe44db7fc': 'ForcedDecay(address,uint24,uint24)',
 '0xec36bf571f136799e8dc0b0b8bea4b04d8bd3d43de838aab0d5fc21d4cbfc455': 'CurveBuy(address,address,uint256,uint256,uint256,uint256)',
 '0x8113d738abdcb6b38357e9d53a54a7157861a09031b453651f0fe7fe151f59df': 'CurveSell(address,address,uint256,uint256,uint256,uint256)',
 '0xa800a2038683844fac66747f771bfdfae862eb28b16bcfa387afa9fbacce8ff7': 'TokenBought(uint256,address,address,uint256,uint256,uint256,uint256)',
 '0x03a4693e592f5e75dc7c136acb39b146d2b4966c0e509c34f362dee02b3b861a': 'TokenSold(uint256,address,address,uint256,uint256,uint256,uint256)',
 '0x6e4f47630b8745b8cacbd44f42a8a33e7eea7cc08ef22fc7630f4f385784ff7d': 'LaunchedToDEX(address,address,uint256,uint256)',
 '0x115c78ad17c4763fb97bca94f3e59dc8cb2e59c9d3862f24a694ec401200f562': 'FlapTokenCirculatingSupplyChanged(address,uint256)',
 '0xda7793e72bf76b338906a98bfb58526d202873ecaf7a5894663053ee69069ce1': 'TokenCurveSet(address,address,uint256)',
 '0x71a10912a55f73d3cced0d1515c2b33c396c80342522bad0e295ccbede556f37': 'TokenCurveSetV2(address,uint256,uint256,uint256)',
 '0x6f10bbe11587431707df676556a0551025a4f66551acdddc5793389e20f0d46e': 'TokenDexSupplyThreshSet(address,uint256)',
 '0x37502bf23c59a12e1036e7580a8dc056803623dbcd0885abb882adfa069ac89e': 'TokenVersionSet(address,uint8)',
 '0x3ceb902d3c555c21c3415b6aa839104b18e4825b2f8324011ff979089a507a8c': 'TokenQuoteSet(address,address)',
 '0xcf2372b9357f0d392563d2cedb11e2b3bf0c14d2b8b75eb8bad073bbea9b0ff9': 'TokenMigratorSet(address,uint8)',
 '0x325114fb533bfc4cffa883f4b9d31f82bf4d977d38112f80e382bbc7f5b39714': 'TokenExtensionEnabled(address,bytes32,address,uint8)',
 '0x4c35e20d1e9bce377c7d9ec1572d934e46d62961f4da8af5beb8002d5906742d': 'FlapTokenProgressChanged(address,uint256)',
 '0x1546924f4680b1b2e093fd251c437c8781d81a21ed8ad1895e1f2c9b78db0cd0': 'FlapTokenTaxSet(address,uint256)',
 '0x46cc246a238d1ca0951a15200994903e2d56cbb0389e63f09d66412a787aa3c0': 'FlapTokenAsymmetricTaxSet(address,uint256,uint256)',
 '0x62c3d276a0a60596ef9bc2d78900e00d8df2eb8101c1b1923e41425251e1d54f': 'TaxOnBondingCurvePaid(address,uint256)',
 '0xb4aa5d6b2390b2b8892ff84cb0ef9a64e969e1af22d049fa61cc2cf66c6ab7bd': 'TaxV2OnBondingCurvePaid(address,uint256)',
 '0x5a1f12f0e2806aa1f6bb0cdd04b35b9120b393587fa12b0bcc27cdee17f3bae8': 'TaxTokenAddressesUpdated(address,address,address)',
 '0x8d92bc87102a75d3a2efbb339c817ac687d129edb1df3027e1f4ad256ad2bfce': 'StuckTaxTokenRecovered(address,uint256,uint256)',
 '0x31a3b20984650bce20de2cc7e24a3b22a069ab56c0b52456b8ceefc2a7169377': 'BitFlagsChanged(uint256,uint256)',
 '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef': 'Transfer(address,address,uint256)',
 '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925': 'Approval(address,address,uint256)',
 '0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c': 'Deposit(address,uint256)',
 '0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65': 'Withdrawal(address,uint256)'}


def _activity_hex(value, size=None):
    if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
        raise ValueError("malformed hex data")
    raw = bytes.fromhex(value[2:])
    if size is not None and len(raw) != size:
        raise ValueError("incorrect hex data length")
    return raw


def _activity_quantity(value):
    if isinstance(value, bool):
        raise ValueError("Boolean is not an RPC quantity")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        result = int(value, 16) if value.startswith("0x") else int(value)
    else:
        raise ValueError("missing RPC quantity")
    if result < 0:
        raise ValueError("negative RPC quantity")
    return result


def _activity_signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _activity_word(raw, kind):
    if len(raw) != 32:
        raise ValueError("ABI word length")
    n = int.from_bytes(raw, "big")
    if kind == "address":
        if n >> 160:
            raise ValueError("address padding")
        return "0x" + raw[-20:].hex()
    if kind == "bytes32":
        return "0x" + raw.hex()
    if kind.startswith("uint"):
        bits = int(kind[4:])
        if n >= 1 << bits:
            raise ValueError("unsigned integer padding")
        return str(n)
    if kind.startswith("int"):
        bits = int(kind[3:])
        signed = _activity_signed(n & ((1 << bits) - 1), bits)
        if n != signed % (1 << 256):
            raise ValueError("signed integer padding")
        return str(signed)
    raise ValueError("unsupported ABI scalar")


def _activity_decode_abi(log, fields):
    parsed = [field.split(":", 1) for field in fields.split()]
    topics = log.get("topics", [])
    if len(topics) != 1 + sum(kind.endswith("@") for _, kind in parsed):
        raise ValueError("topic count does not match indexed ABI fields")
    data = _activity_hex(log.get("data", "0x"))
    head_bytes = 32 * sum(not kind.endswith("@") for _, kind in parsed)
    if len(data) < head_bytes or len(data) % 32:
        raise ValueError("event data has incorrect ABI size")
    ti, di, dynamic_ranges, values = 1, 0, [], {}
    for name, kind in parsed:
        indexed = kind.endswith("@")
        kind = kind.rstrip("@")
        if indexed:
            word = _activity_hex(topics[ti], 32)
            ti += 1
        else:
            word = data[di:di + 32]
            di += 32
        if not kind.endswith("[]"):
            values[name] = _activity_word(word, kind)
            continue
        if indexed:
            raise ValueError("hashed indexed arrays cannot be decoded")
        offset = int.from_bytes(word, "big")
        if offset < head_bytes or offset % 32 or offset + 32 > len(data):
            raise ValueError("dynamic ABI offset is invalid")
        count = int.from_bytes(data[offset:offset + 32], "big")
        end = offset + 32 + 32 * count
        if end > len(data):
            raise ValueError("dynamic ABI array is truncated")
        values[name] = [_activity_word(data[k:k + 32], kind[:-2])
                        for k in range(offset + 32, end, 32)]
        dynamic_ranges.append((offset, end))
    cursor = head_bytes
    for start, end in sorted(dynamic_ranges):
        if start != cursor:
            raise ValueError("noncanonical or overlapping dynamic ABI data")
        cursor = end
    if cursor != len(data):
        raise ValueError("extra data after ABI event fields")
    if "bin_ids" in values and len(values["bin_ids"]) != len(values["amounts"]):
        raise ValueError("bin IDs and amounts differ in length")
    return values


def _activity_unpack_ekubo(values):
    if "balance_update" in values:
        n = int(values["balance_update"], 16)
        values["amount0"] = str(_activity_signed(n >> 128, 128))
        values["amount1"] = str(_activity_signed(n & ((1 << 128) - 1), 128))
    if "state_after" in values:
        n = int(values["state_after"], 16)
        values["sqrt_ratio"] = str(n >> 160)
        values["tick"] = str(_activity_signed((n >> 128) & 0xffffffff, 32))
        values["liquidity"] = str(n & ((1 << 128) - 1))


def _activity_decode(log, group):
    topics = log.get("topics", [])
    if group == "ekubo" and not topics:
        raw = _activity_hex(log.get("data", "0x"))
        if len(raw) == 116:
            values = {"locker": "0x" + raw[:20].hex(),
                      "native_pool_id": "0x" + raw[20:52].hex(),
                      "balance_update": "0x" + raw[52:84].hex(),
                      "state_after": "0x" + raw[84:116].hex()}
            _activity_unpack_ekubo(values)
            return {"kind": "Swap", "event_signature": "EkuboV3PackedSwap",
                    "decode_status": "recognized_layout", "values": values,
                    "amount_sign_convention": "positive_is_input_to_core_pool"}
    signature = _ACTIVITY_TOPICS.get(topics[0].lower()) if topics else None
    if signature:
        expected_group, fields = _ACTIVITY_LAYOUTS[signature]
        if expected_group == group or (group == "ordinary" and expected_group == "token"):
            try:
                values = _activity_decode_abi(log, fields)
            except (ValueError, TypeError, IndexError) as exc:
                return {"kind": "Unclassified", "event_signature": signature,
                        "decode_status": "invalid_layout", "decode_error": str(exc)}
            if group == "ekubo":
                _activity_unpack_ekubo(values)
            event = {"kind": signature.split("(", 1)[0], "event_signature": signature,
                     "decode_status": "recognized_layout", "values": values}
            if event["kind"] in {"CurveBuy", "CurveSell", "TokenBought", "TokenSold"}:
                event["trade_action"] = "buy" if event["kind"] in {"CurveBuy", "TokenBought"} else "sell"
                event["kind"] = "Swap"
            if event["kind"] == "Swap" and "amount0" in values:
                event["amount_sign_convention"] = (
                    "negative_is_input_to_core_pool" if group == "v4"
                    else "positive_is_input_to_core_pool")
            return event
    return {"kind": "Unclassified", "decode_status": "unknown_layout"}


def _activity_log_ref(log, receipt=None):
    receipt = receipt or {}
    tx_hash = log.get("transactionHash", receipt.get("transactionHash"))
    _activity_hex(tx_hash, 32)
    return {"transaction_hash": tx_hash.lower(),
            "transaction_index": _activity_quantity(log.get("transactionIndex", receipt.get("transactionIndex"))),
            "log_index": _activity_quantity(log.get("logIndex")),
            "emitter": "0x" + _activity_hex(log.get("address"), 20).hex()}


def _activity_pool_identity(pool, chain_id):
    address = pool.get("address", pool.get("venue_address"))
    address = "0x" + _activity_hex(address, 20).hex()
    key = pool.get("pool_key", address)
    family = pool.get("family", "unsupported")
    if family == "native_wrapper" and key == "native_wrap":
        pass
    elif family == "unsupported" and isinstance(key, str) and ":" in key:
        # The discovery layer retains undecodable creation claims by tx hash
        # and log index. This is evidence identity, not a decoded pool address.
        pieces = key.split(":")
        if len(pieces) != 2 or not pieces[1].startswith("0x"):
            raise ValueError("unsupported creation-evidence key is malformed")
        _activity_hex(pieces[0], 32)
        _activity_quantity(pieces[1])
        key = key.lower()
    else:
        raw_key = _activity_hex(key)
        if len(raw_key) not in (20, 32):
            raise ValueError("pool key must be an address, bytes32 ID, native_wrap or unsupported creation-evidence key")
        key = "0x" + raw_key.hex()
    identity = f"{chain_id}:{address}:{key}"
    if pool.get("pool_id", identity).lower() != identity:
        raise ValueError("pool_id disagrees with chain/address/pool_key")
    return identity, address, key


def build_activity_index(pools, receipts, chain_id=4663):
    """Attribute log-derived activity, without asserting all state writes emit logs.

    All logs emitted by ordinary pool contracts are referenced, including unknown
    events. V4, Ekubo and Flap singleton logs are routed only by an identified pool
    ID. Flap uses the launched token's address as its pool key, not the portal.
    Underlying-token transfers are attached only when an ordinary pool address is
    the transfer sender/recipient. Token configuration events and explicit hook,
    plugin, factory or oracle dependencies are conservatively marked separately.

    activity_dependencies entries may be address strings or dictionaries with
    address and an optional kind. Underlying tokens are included automatically.
    Generic token Transfer/Approval/Deposit/Withdrawal logs do not mark every pool
    sharing that token. A transfer involving a singleton's shared balance cannot
    identify an individual pool, and therefore remains only in the raw header.
    """
    result = ActivityIndex()
    ordinary, singleton, dependencies, token_sets = {}, {}, {}, {}
    pools_iter = pools.values() if isinstance(pools, dict) else pools
    known_ids = set()
    unresolved_identity_count = 0
    for pool in pools_iter:
        identity, address, key = _activity_pool_identity(pool, chain_id)
        if identity in known_ids:
            raise ValueError("duplicate pool identity in activity input")
        known_ids.add(identity)
        family = pool.get("family", "unsupported")
        if family == "unsupported" and ":" in key:
            unresolved_identity_count += 1
            # Its address may be the factory/manager that emitted creation,
            # rather than a pool. Attributing all its logs would invent edges.
            continue
        is_singleton = len(key) == 66 or family in ("v4", "ekubo", "flap_curve")
        if is_singleton:
            singleton.setdefault(address, {})[key] = (identity, family)
        else:
            ordinary.setdefault(address, []).append(identity)
        tokens = set()
        for token in pool.get("tokens", []):
            token_address = token.get("address") if isinstance(token, dict) else token
            tokens.add("0x" + _activity_hex(token_address, 20).hex())
        token_sets[identity] = tokens
        dep_map = {token: "token" for token in tokens if int(token, 16) != 0}
        for dep in pool.get("activity_dependencies", []):
            dep_address = dep.get("address") if isinstance(dep, dict) else dep
            dep_address = "0x" + _activity_hex(dep_address, 20).hex()
            dep_kind = dep.get("kind", "dependency") if isinstance(dep, dict) else "dependency"
            if dep_address in tokens:
                dep_kind = "token"
            if int(dep_address, 16) and dep_address != address:
                dep_map[dep_address] = dep_kind
        for dep_address, kind in dep_map.items():
            dependencies.setdefault(dep_address, []).append((identity, kind))

    logs, seen, block_hashes, receipt_hashes = [], {}, set(), set()
    for receipt in receipts:
        tx_hash = receipt.get("transactionHash", "").lower()
        _activity_hex(tx_hash, 32)
        if tx_hash in receipt_hashes:
            raise ValueError("duplicate transaction receipt")
        receipt_hashes.add(tx_hash)
        if receipt.get("blockHash"):
            block_hashes.add(receipt["blockHash"].lower())
        if "status" in receipt and _activity_quantity(receipt["status"]) == 0 and receipt.get("logs"):
            raise ValueError("reverted transaction cannot contain committed receipt logs")
        for log in receipt.get("logs", []):
            if log.get("removed"):
                raise ValueError("removed log in fixed-block receipt set")
            ref = _activity_log_ref(log, receipt)
            if ref["transaction_hash"] != tx_hash:
                raise ValueError("log transaction hash disagrees with its receipt")
            if receipt.get("transactionIndex") is not None and ref["transaction_index"] != _activity_quantity(receipt["transactionIndex"]):
                raise ValueError("log transaction index disagrees with its receipt")
            if log.get("blockHash"):
                block_hashes.add(log["blockHash"].lower())
            key = (ref["transaction_hash"], ref["log_index"])
            if key in seen:
                if seen[key] != log:
                    raise ValueError("conflicting duplicate receipt log")
                continue
            seen[key] = log
            logs.append((ref, log))
    if len(block_hashes) > 1:
        raise ValueError("activity receipts contain multiple blocks")
    logs.sort(key=lambda item: (item[0]["transaction_index"], item[0]["log_index"]))
    unassigned, unresolved_singleton, matched_logs, unknown_pool_events = [], [], set(), 0

    def attach(identity, event, ref, dependency_kind=None):
        nonlocal unknown_pool_events
        activity = result.setdefault(identity, empty_pool_activity())
        entry = dict(ref)
        entry.update(event)
        activity["possibly_changed"] = True
        if dependency_kind is not None:
            entry["dependency_kind"] = dependency_kind
            activity["dependency_touched"] = True
            activity["dependency_events"].append(entry)
        else:
            activity["events"].append(entry)
            if event["kind"] == "Swap":
                activity["swap_affected"] = True
                activity["swap_event_count"] += 1
            if event["kind"] in {"Mint", "Burn", "ModifyLiquidity", "PositionUpdated", "DepositedToBins", "WithdrawnFromBins"}:
                activity["liquidity_affected"] = True
            if event["kind"] == "Unclassified":
                unknown_pool_events += 1
        matched_logs.add((ref["transaction_hash"], ref["log_index"]))

    for ref, log in logs:
        address = ref["emitter"]
        for identity in ordinary.get(address, ()):
            attach(identity, _activity_decode(log, "ordinary"), ref)
        if address in singleton:
            topics = log.get("topics", [])
            signature = _ACTIVITY_TOPICS.get(topics[0].lower()) if topics else None
            group = _ACTIVITY_LAYOUTS[signature][0] if signature else None
            if not topics:
                group = "ekubo"
            if group in ("v4", "ekubo", "flap_curve"):
                event = _activity_decode(log, group)
                values = event.get("values", {})
                native_id = values.get("native_pool_id", values.get("token"))
                match = singleton[address].get(native_id)
                if match and match[1] == group:
                    attach(match[0], event, ref)
                else:
                    diagnostic = dict(ref, reason="native_pool_id_unresolved")
                    if native_id:
                        diagnostic["native_pool_id"] = native_id
                    unresolved_singleton.append(diagnostic)
            elif group == "flap_global":
                event = _activity_decode(log, group)
                matched_global = False
                if event["decode_status"] == "recognized_layout":
                    for identity, family in singleton[address].values():
                        if family == "flap_curve":
                            attach(identity, event, ref, "portal_configuration")
                            matched_global = True
                if not matched_global:
                    unresolved_singleton.append(dict(ref, reason="portal_configuration_unresolved"))
            else:
                unresolved_singleton.append(dict(ref, reason="unknown_singleton_layout"))

        token_event = _activity_decode(log, "token")
        token_kind = token_event["kind"]
        balance_targets = set()
        if token_kind in {"Transfer", "Deposit", "Withdrawal"}:
            for account in (token_event["values"].get("sender"), token_event["values"].get("recipient")):
                for identity in ordinary.get(account, ()):
                    if address in token_sets[identity]:
                        balance_targets.add(identity)
            for identity in sorted(balance_targets):
                attach(identity, token_event, ref, "underlying_token_balance")

        for identity, kind in dependencies.get(address, ()):
            if identity in balance_targets:
                continue
            if kind == "token" and token_kind in {"Transfer", "Approval", "Deposit", "Withdrawal"}:
                continue
            if identity in ordinary.get(address, ()):
                continue
            dep_event = token_event if kind == "token" else {"kind": "DependencyLog", "decode_status": "raw_reference"}
            attach(identity, dep_event, ref, kind)

        if (ref["transaction_hash"], ref["log_index"]) not in matched_logs:
            unassigned.append(ref)

    result.summary = {
        "attribution_method": "receipt_logs_and_declared_dependencies",
        "complete_state_change_attribution": False,
        "limitations": [
            "Eventless writes, arbitrary token behavior and undeclared dependencies require protocol-specific analysis or traces.",
            "A recognized event layout does not independently prove contract implementation semantics.",
            "Dependency touches are conservative candidates, not proof of changed swap prices.",
            "Singleton shared-balance transfers do not uniquely identify individual pools.",
        ],
        "receipt_count": len(receipt_hashes),
        "raw_log_count": len(logs),
        "matched_log_count": len(matched_logs),
        "pool_count_with_activity": len(result),
        "pool_count_with_unresolved_identity": unresolved_identity_count,
        "swap_pool_count": sum(activity["swap_affected"] for activity in result.values()),
        "swap_event_count": sum(activity["swap_event_count"] for activity in result.values()),
        "unknown_pool_event_count": unknown_pool_events,
        "unassigned_log_refs": unassigned,
        "unresolved_singleton_log_refs": unresolved_singleton,
    }
    return result


# Additional verified implementation profiles can be added here without another
# input/config file. A factory address is evidence of the deployment, not a
# substitute for independently auditing its bytecode and any upgrade authority.
V3_FACTORY_PROFILES = {
    '0x1f7d7550b1b028f7571e69a784071f0205fd2efa': {
        'protocol':'uniswap_v3',
        'source':'https://developers.uniswap.org/docs/protocols/v3/deployments/v3-robinhood-chain-deployments'},
    '0x0bfbcf9fa4f9c56b0f40a671ad40e0805a091865': {
        'protocol':'pancakeswap_v3',
        'source':'https://developer.pancakeswap.finance/contracts/v3/addresses'},
    '0xe51960f1b45f1c9fb6d166e6a884f866fc70433b': {
        'protocol':'sushiswap_v3',
        'source':'https://sourcify.dev/server/v2/contract/4663/0xe51960f1b45f1c9fb6d166e6a884f866fc70433b?fields=all',
        'deployment_source':'https://docs.pools.fun/contracts/',
        'pricing_source':'https://github.com/Uniswap/v3-core/blob/main/contracts/UniswapV3Pool.sol',
        # Verified factory embeds canonical UniswapV3Pool/SwapMath sources;
        # getPool(token0, token1, fee) authenticates each immutable deployment.
        'verified_factory_runtime_hash':'0x1d515a200d61f60a4075b5895f5f282b05e0772ca0749f9fa1589e981165d5f0',
        'verification_block_number':80_029_213},
}

# Ramses has a spacing-keyed registry, mutable swap fees and weekly accounting.
# These pins were matched to Sourcify's compiler output at the fixed target;
# masking is restricted to the compiler's immutable references, not libraries.
RAMSES_V3_FACTORY = '0xe0c4ceb92d08ca985bb70fe0a22feb121a9854a8'
RAMSES_V3_PROFILE = {
    'protocol': 'ramses_v3',
    'source': 'https://sourcify.dev/server/v2/contract/4663/0x584eb229d4130f68d8d323e8e1e787be47260d70?fields=all',
    'factory_source': 'https://sourcify.dev/server/v2/contract/4663/' + RAMSES_V3_FACTORY + '?fields=all',
    'verified_factory_runtime_hash': '0x4d2c71a9866c8749b60e35d7af93fbd5ba73a180013b748070e13103c7001d30',
    'verified_pool_immutable_masked_runtime_hash': '0xe91862aa6288dd3e7ea0551a6f4371fedc7f8fb94504249c3a5df4ab425e7621',
    'verification_block_number': DEFAULT_BLOCK,
    'registry_key': 'tick_spacing', 'fee_mutable': True,
    'liquidity_mint_signature': 'Mint(address,address,uint256,int24,int24,uint128,uint256,uint256)',
}
_RAMSES_IMMUTABLE_OFFSETS = {
    'factory': (596, 1439, 2262, 4290, 5542),
    'token0': (3177, 4410, 7272, 13039, 13571, 18539),
    'token1': (2132, 3101, 4457, 7224, 12831, 18406),
    'tick_spacing': (2192, 8718, 8892, 9172, 11585, 11879, 12024, 12093, 18987),
    'max_liquidity_per_tick': (5667, 19032),
}
_RAMSES_LIBRARIES = {
    'oracle': ('0x9401487aa2ee7e2a3afee84cbdc7c59217f564c5', '0x715a29da004d026ed78cad7904f69e9c0bde8ada134677984be6af99a9a18030'),
    'position': ('0xda5865c151f966bfc8a2d3ddd79ca5eb73a5a34c', '0xe150aed0067506b21195d67e9368f6a211601f44e0b709f314f3a4f14f488185'),
    'protocol_actions': ('0x154fbf94559c46c47c49e0b3c1bc1132d423927e', '0xcdb24dc0b9bc6641816581b1a97f4da0bb13ab765e3c089fe431e871e630690e'),
}
_RAMSES_STORAGE = int('f047b0c59244a0faf8e48cb6b6fde518e6717176152b6dd953628cd9dccb2800', 16)


def cl_factory_profile(pool):
    factory = str(pool.get('factory', '')).lower()
    if pool.get('family') == 'v3' and factory == RAMSES_V3_FACTORY:
        return RAMSES_V3_PROFILE
    return V3_FACTORY_PROFILES.get(factory)


def cl_membership_job(pool):
    factory, parameters = pool['factory'].lower(), pool['parameters']
    if factory == RAMSES_V3_FACTORY:
        return factory, 'getPool(address,address,int24)', (*pool['tokens'], int(parameters['tick_spacing']))
    return factory, 'getPool(address,address,uint24)', (*pool['tokens'], int(parameters['configured_fee']))


def ramses_verify_factory(ctx):
    if getattr(ctx, '_ramses_factory_verified_at', None) == ctx.block_hash:
        return
    if ctx.codehash(RAMSES_V3_FACTORY) != RAMSES_V3_PROFILE['verified_factory_runtime_hash']:
        raise CaptureError('Ramses factory runtime differs from pinned verified source')
    for role, (address, expected) in _RAMSES_LIBRARIES.items():
        if ctx.codehash(address) != expected:
            raise CaptureError('Ramses linked ' + role + ' runtime differs from pinned verified source')
    ctx._ramses_factory_verified_at = ctx.block_hash


def ramses_validate_runtime(code, pool):
    """Match code and every immutable to compiler references and discovery."""
    if not _is_hex(code) or len(code) != 2 + 21609 * 2:
        raise CaptureError('Ramses pool runtime length differs from pinned verified source')
    spacing = int(pool['parameters']['tick_spacing'])
    cl_bitmap_bounds(spacing)
    minimum, maximum = -((-CL_MIN_TICK) // spacing) * spacing, (CL_MAX_TICK // spacing) * spacing
    maximum_liquidity = ((1 << 128) - 1) // ((maximum - minimum) // spacing + 1)
    expected = {'factory': int(RAMSES_V3_FACTORY, 16), 'token0': int(pool['tokens'][0], 16),
                'token1': int(pool['tokens'][1], 16), 'tick_spacing': spacing,
                'max_liquidity_per_tick': maximum_liquidity}
    masked = bytearray.fromhex(code[2:])
    for name, offsets in _RAMSES_IMMUTABLE_OFFSETS.items():
        for offset in offsets:
            if int.from_bytes(masked[offset:offset + 32], 'big') != expected[name]:
                raise CaptureError('Ramses immutable ' + name + ' disagrees with discovery')
            masked[offset:offset + 32] = bytes(32)
    if '0x' + keccak256(masked).hex() != RAMSES_V3_PROFILE['verified_pool_immutable_masked_runtime_hash']:
        raise CaptureError('Ramses pool runtime differs from pinned verified source')
    return maximum_liquidity


def ramses_verify_pool(ctx, pool):
    ramses_verify_factory(ctx)
    address = pool['address'].lower()
    code = ctx.code(address)
    maximum_liquidity = ramses_validate_runtime(code, pool)
    evidence = {'runtime_code_hash': '0x' + keccak256(bytes.fromhex(code[2:])).hex(),
                'runtime_independently_matched_to_source': True,
                'immutable_masked_runtime_hash': RAMSES_V3_PROFILE['verified_pool_immutable_masked_runtime_hash'],
                'block_hash': ctx.block_hash, 'max_liquidity_per_tick': maximum_liquidity}
    pool['_ramses_runtime_verification'] = evidence
    return evidence


def ramses_period_tick_slots(ticks, period):
    slots = []
    for tick in ticks:
        tick_base = int.from_bytes(keccak256(abi_encode(['int24', 'uint256'], [tick, _RAMSES_STORAGE + 9])), 'big')
        slots.append(int.from_bytes(keccak256(abi_encode(['uint256', 'uint256'], [period, (tick_base + 4) % (1 << 256)])), 'big'))
    return slots


def ramses_read_storage(ctx, address, slots):
    values = []
    for offset in range(0, len(slots), 256):
        batch = slots[offset:offset + 256]
        # The minimal ABI encoder deliberately lacks dynamic arrays.
        data = '0x' + keccak256(b'readStorage(bytes32[])')[:4].hex()
        data += ( _word(32) + _word(len(batch)) + b''.join(_word(slot) for slot in batch)).hex()
        raw = ctx.raw('eth_call', [{'to': address, 'data': data}, ctx.block_ref])
        words = cl_words(raw)
        if len(words) != len(batch) + 2 or words[:2] != [32, len(batch)]:
            raise CaptureError('Invalid Ramses readStorage array ABI')
        values.extend(words[2:])
    return values


def ramses_capture_weekly(ctx, pool, state):
    """Capture the namespace/period inputs read by the verified swap at N's time.

    Weekly Tick.cross writes do not alter amount stepping, but retain their
    current-period mapping so stateful quotes need not invent accounting state.
    At secondsAgo=0, Oracle.observeSingle/newPeriod read only the latest entry.
    """
    address = pool['address'].lower()
    jobs = [(address, signature, ()) for signature in ('lastPeriod()',
            'grossFeeGrowthGlobal0X128()', 'grossFeeGrowthGlobal1X128()', 'protocolFees()')]
    jobs.extend([(address, 'observations(uint256)', (state['oracle']['observation_index'],)),
                 (RAMSES_V3_FACTORY, 'poolFeeProtocol(address)', (address,))])
    raw = ctx.calls(jobs)
    last_period = cl_words(raw[0], 1)[0]
    period = (ctx.block_timestamp & ((1 << 32) - 1)) // 604800
    if last_period > period:
        raise CaptureError('Ramses lastPeriod is ahead of captured uint32 block timestamp')
    observation = cl_words(raw[4], 4)
    state['oracle']['latest_observation'] = {
        'block_timestamp': cl_uint(observation[0], 32),
        'tick_cumulative': cl_int(observation[1], 56),
        'seconds_per_liquidity_cumulative_x128': cl_uint(observation[2], 160),
        'initialized': cl_bool(observation[3]),
    }
    state['oracle']['latest_sufficient_for_swap_at_block_timestamp'] = True
    state['gross_fee_growth_global_x128'] = [cl_words(raw[1], 1)[0], cl_words(raw[2], 1)[0]]
    state['protocol_fees'] = [cl_uint(value, 128) for value in cl_words(raw[3], 2)]
    state['factory_protocol_fee_pips'] = cl_uint(cl_words(raw[5], 1)[0], 24)
    if state['factory_protocol_fee_pips'] > 1_000_000:
        raise CaptureError('Ramses factory protocol fee exceeds its millionths denominator')
    periods = {}
    def read_periods(indices):
        indices = sorted(set(indices) - periods.keys())
        values = ctx.calls([(address, 'periods(uint256)', (index,)) for index in indices])
        for index, value in zip(indices, values):
            w = cl_words(value, 4)
            periods[index] = {'previous_period': cl_uint(w[0], 32),
                'start_tick': cl_int(w[1], 24), 'last_tick': cl_int(w[2], 24),
                'end_seconds_per_liquidity_period_x128': cl_uint(w[3], 160)}
    read_periods([last_period, period])
    read_periods([values['previous_period'] for values in periods.values()])
    ticks = state['ticks']
    current_values = ramses_read_storage(ctx, address,
                                        ramses_period_tick_slots([tick['tick'] for tick in ticks], period))
    for tick, value in zip(ticks, current_values):
        tick['period_seconds_per_liquidity_outside_x128'] = {'period': period, 'value': value}
    state['weekly_accounting'] = {
        'block_period': period, 'last_period': last_period, 'advance_required': last_period != period,
        'period_duration_seconds': 604800, 'periods': {str(index): value for index, value in sorted(periods.items())},
        'tick_current_period_mapping_complete': True,
        'storage_namespace': '0x' + format(_RAMSES_STORAGE, '064x'),
        'storage_layout': 'PoolState._ticks at namespace+9; TickInfo period mapping at tick_base+4',
        'future_period_accounting_supported': False,
    }
    state['max_liquidity_per_tick'] = pool['_ramses_runtime_verification']['max_liquidity_per_tick']
    return [{'role': 'ramses_' + role + '_library', 'address': dependency,
             'runtime_code_hash': expected, 'runtime_independently_matched_to_source': True,
             'storage_context': 'delegatecall_into_pool_namespace'}
            for role, (dependency, expected) in _RAMSES_LIBRARIES.items()]


def pool_identity(pool):
    return f'{CHAIN_ID}:{pool["address"].lower()}:{pool["pool_key"].lower()}'


def compact_creation(pool):
    """Avoid retaining millions of full historical log objects in RAM."""
    raw = pool.get('creation')
    if isinstance(raw,dict) and 'blockNumber' in raw and pool['family'] != 'unsupported':
        pool['creation'] = {
            'block_number':int(raw['blockNumber'],16), 'block_hash':raw['blockHash'],
            'transaction_hash':raw['transactionHash'], 'transaction_index':int(raw['transactionIndex'],16),
            'log_index':int(raw['logIndex'],16),
        }
    for field in ('family','address','pool_key','factory'):
        if isinstance(pool.get(field),str):
            pool[field] = sys.intern(pool[field])
    pool['tokens'] = [sys.intern(address) for address in pool.get('tokens',[])]
    pool['pool_id'] = pool_identity(pool)
    return pool


def _merge_discovery_claim(registry, pool):
    pool = compact_creation(pool)
    previous = registry.get(pool['pool_id'])
    if previous is None:
        registry[pool['pool_id']] = pool
    elif any(previous.get(key) != pool.get(key) for key in
             ('family', 'address', 'pool_key', 'factory', 'tokens', 'parameters')):
        previous['discovery_error'] = 'Conflicting creation claims for one pool identity'
        previous['conflicting_creation'] = pool['creation']
    return pool


def _open_discovery_progress(ctx):
    """Recover committed pages; final pools JSONL replaces this same file."""
    path = Path(ctx.progress_path)
    expected = {'record_type': 'capture_progress', 'stage': 'discovery',
                'chain_id': CHAIN_ID, 'block_number': ctx.block_number,
                'block_hash': ctx.block_hash.lower(), 'checkpoint_version': 2,
                'discovery_definition_sha256': hashlib.sha256((json.dumps(_DISCOVERY_LAYOUTS,
                    sort_keys=True, separators=(',', ':')) + inspect.getsource(_normalize_creation)
                    + inspect.getsource(decode_creation_log) + inspect.getsource(decode_launch_creation)
                    + inspect.getsource(supplemental)).encode()).hexdigest()}
    ctx._state_progress_offset = None
    digest = hashlib.sha256()
    if getattr(ctx, 'overwrite', False) or not path.exists():
        stream = path.open('wb+' if getattr(ctx, 'overwrite', False) else 'xb+')
        _write_line(stream, expected, digest)
        stream.flush()
        os.fsync(stream.fileno())
        ctx._discovery_digest = digest
        return stream, {}, 0
    stream = path.open('rb+')
    try:
        first = stream.readline()
        try:
            header = json.loads(first)
        except (ValueError, UnicodeError) as exc:
            raise CaptureError('Existing pools.jsonl has no valid progress header') from exc
        if not first.endswith(b'\n') or header != expected:
            raise CaptureError('Existing pools.jsonl is complete or belongs to another discovery target')
        header_end = committed_end = stream.tell()
        digest.update(first)
        committed_digest = digest.copy()
        next_block = 0
        # First pass locates the durable prefix without retaining partial pages.
        while True:
            line_start = stream.tell()
            line = stream.readline()
            if not line or not line.endswith(b'\n'):
                break
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError):
                raise CaptureError('Discovery checkpoint contains malformed committed data') from None
            if not isinstance(row, dict):
                raise CaptureError('Discovery checkpoint record is not an object')
            if row.get('record_type') == 'cursor':
                number = row.get('next_block')
                if (type(number) is not int or not next_block <= number <= ctx.block_number + 1
                        or row.get('sha256_before_cursor') != digest.hexdigest()):
                    raise CaptureError('Invalid discovery progress cursor')
                digest.update(line)
                next_block, committed_end = number, stream.tell()
                committed_digest = digest.copy()
            elif row.get('record_type') == 'state_progress':
                if next_block != ctx.block_number + 1:
                    raise CaptureError('Pool state checkpoint precedes complete discovery')
                ctx._state_progress_offset = line_start
                break
            elif row.get('record_type') != 'candidate' or not isinstance(row.get('pool'), dict):
                break
            else:
                digest.update(line)
        registry = {}
        stream.seek(header_end)
        while stream.tell() < committed_end:
            row = json.loads(stream.readline())
            if row['record_type'] == 'candidate':
                _merge_discovery_claim(registry, row['pool'])
        stream.seek(committed_end)
        if ctx._state_progress_offset is None:
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
        ctx._discovery_digest = committed_digest
        say(f'Resumed {len(registry):,} candidates; discovery starts at block {next_block:,}')
        return stream, registry, next_block
    except BaseException:
        stream.close()
        raise


def discover_registry(ctx):
    """One union-topic scan, checkpointing each fully consumed history page."""
    stream, registry, next_block = _open_discovery_progress(ctx)
    by_topic = {DISCOVERY_TOPICS[item['signature']]: item for item in _DISCOVERY_LAYOUTS}
    extra = {topic: signature for signature, topic in supplemental.EXTRA_TOPICS.items()}
    launch = {'0x' + keccak256(signature.encode()).hex(): signature
              for signature in (PONS_LAUNCHED_SIGNATURE, FLAP_CREATED_SIGNATURE)}
    previous, previous_hash, previous_log = None, None, None
    prior_progress = getattr(ctx.history, 'on_progress', None)

    def commit(number):
        nonlocal next_block
        if (type(number) is not int or not next_block <= number <= ctx.block_number + 1
                or (previous is not None and previous[0] >= number)):
            raise DiscoveryConsistencyError('History page cursor does not follow all delivered logs')
        if number != next_block:
            _write_line(stream, {'record_type': 'cursor', 'next_block': number,
                'sha256_before_cursor': ctx._discovery_digest.hexdigest()}, ctx._discovery_digest)
            stream.flush()
            os.fsync(stream.fileno())
            next_block = number

    ctx.history.on_progress = commit
    try:
        if next_block > ctx.block_number:
            return registry
        scan_start = next_block
        for log in ctx.get_logs({'topics': [list(dict.fromkeys([*by_topic, *launch, *extra]))]}, scan_start, ctx.block_number):
            if not isinstance(log, dict) or log.get('removed', False) is not False:
                raise DiscoveryConsistencyError('Removed or invalid discovery log')
            position = tuple(_discovery_quantity(log.get(key), key)
                             for key in ('blockNumber', 'transactionIndex', 'logIndex'))
            block_hash = '0x' + _discovery_hex(log.get('blockHash'), 32, 'block hash').hex()
            emitter = '0x' + _discovery_hex(log.get('address'), 20, 'log emitter').hex()
            _discovery_hex(log.get('transactionHash'), 32, 'transaction hash')
            if not scan_start <= position[0] <= ctx.block_number:
                raise DiscoveryConsistencyError('Discovery log is outside the requested range')
            if position[0] == ctx.block_number and block_hash != ctx.block_hash.lower():
                raise DiscoveryConsistencyError('Discovery log differs from the pinned target hash')
            if previous is not None:
                if position == previous and log == previous_log:
                    continue
                if (position <= previous or (position[0] == previous[0] and
                        (block_hash != previous_hash or position[2] <= previous[2]))):
                    raise DiscoveryConsistencyError('Discovery logs are unordered or inconsistent')
            previous, previous_hash, previous_log = position, block_hash, log
            topics = log.get('topics')
            topic = topics[0].lower() if isinstance(topics, list) and topics and isinstance(topics[0], str) else None
            layout = by_topic.get(topic)
            signature = layout['signature'] if layout else launch.get(topic) or extra.get(topic)
            try:
                if layout:
                    try:
                        pool = _normalize_creation(log, layout, decode_creation_log(log, layout))
                    except DiscoveryDecodeError:
                        if topic not in extra:
                            raise
                        pool = supplemental.decode_extra(log)
                elif topic in launch:
                    pool = decode_launch_creation(log)
                elif topic in extra:
                    pool = supplemental.decode_extra(log)
                else:
                    raise DiscoveryDecodeError('Unrecognized topic despite the discovery filter')
            except (CaptureError, ValueError, TypeError) as exc:
                pool = _unsupported_creation(log, emitter, exc, signature)
            pool = compact_creation(pool)
            _write_line(stream, {'record_type': 'candidate', 'pool': pool}, ctx._discovery_digest)
            old_size = len(registry)
            _merge_discovery_claim(registry, pool)
            if len(registry) != old_size and len(registry) % 50_000 == 0:
                say(f'Discovered {len(registry):,} candidate pools')
        commit(ctx.block_number + 1)
        return registry
    finally:
        ctx.history.on_progress = prior_progress
        stream.close()


def wrapper_pool():
    pool = {'family':'native_wrapper','address':WETH,'pool_key':'native_wrap','factory':None,
            'tokens':[NATIVE,WETH], 'parameters':{'conversion_numerator':1,'conversion_denominator':1},
            'creation':None,
            'discovery':{'method':'documented_native_wrapper', 'implementation_validated':False}}
    pool['pool_id'] = pool_identity(pool)
    return pool


def benchmark_tokens(pool, merge_native=False):
    """Graph-only aliases; settlement asset identities in pool['tokens'] stay intact."""
    return list(dict.fromkeys(NATIVE if merge_native and token == WETH else token
                              for token in pool.get('tokens', [])))


def topology_resolved(pool):
    """Whether the pool's settlement-token identities can support leaf pruning."""
    tokens = pool.get('tokens')
    return (not pool.get('discovery_error')
            and not (pool.get('parameters') or {}).get('quote_token_pending_pinned_getter')
            and isinstance(tokens, (list, tuple))
            and all(isinstance(token, str) and token for token in tokens)
            and len(set(tokens)) >= 2)


def cycle_selection(pools, merge_native=False):
    """Peel binary leaf pools in O(tokens + pools + token incidences).

    Parallel pools and bridges between cyclic components survive. Multi-asset
    pools anchor their tokens conservatively; their internal pairs are never
    counted as independent pools. Unresolved identities disable pruning because
    their missing connections could close a cycle anywhere in the known graph.
    """
    keep = {pool['pool_id'] for pool in pools}
    adjacency, edges, anchors = defaultdict(list), [], set()
    for pool in pools:
        ident = pool['pool_id']
        if not topology_resolved(pool):
            return keep, {}
        original_tokens = set(pool['tokens'])
        tokens = benchmark_tokens(pool, merge_native)
        if len(original_tokens) > 2:
            anchors.update(tokens)
            continue
        if len(tokens) < 2:
            continue  # A native/wrapped conversion is not a projected cycle edge.
        a, b = tokens
        edge = len(edges)
        edges.append((ident, a, b))
        adjacency[a].append(edge)
        adjacency[b].append(edge)
    degree = {token: len(incident) for token, incident in adjacency.items()}
    leaves = deque(token for token in degree if degree[token] == 1 and token not in anchors)
    reasons = {}
    while leaves:
        token = leaves.popleft()
        if degree[token] != 1:
            continue
        ident, a, b = next(edges[edge] for edge in adjacency[token] if edges[edge][0] in keep)
        keep.remove(ident)
        reasons[ident] = 'leaf_pool_in_discovered_token_multigraph'
        for endpoint in (a, b):
            degree[endpoint] -= 1
            if degree[endpoint] == 1 and endpoint not in anchors:
                leaves.append(endpoint)
    return keep, reasons


def _single_word(raw):
    if not _is_hex(raw,32):
        raise CaptureError('Expected exactly one ABI word')
    return int(raw,16)


def capture_wrapper(ctx,pool):
    code = ctx.code(WETH)
    if code == '0x':
        raise CaptureError('Documented native wrapper has no code at the target')
    supply = _single_word(ctx.call(WETH,'totalSupply()'))
    balance = int(ctx.raw('eth_getBalance',[WETH,ctx.block_ref]),16)
    return {'state':{'model':'native_wrapper','rate_numerator':1,'rate_denominator':1,
                     'native_backing':balance,'total_supply':supply,'code_hash':ctx.codehash(WETH),
                     'gas_cost_included':False},
            'coverage':{'complete':balance >= supply, 'scope':'local_swap_quote',
                        'unresolved':[] if balance >= supply else ['insufficient_native_backing'],
                        'assumptions':['documented_canonical_wrapper_deposit_withdraw_semantics']},
            'dependencies':[], 'activity_dependencies':[WETH]}


def _append_unresolved(result,message):
    coverage = result.setdefault('coverage',{'scope':'local_swap_quote','complete':False,'unresolved':[]})
    coverage['complete'] = False
    unresolved = coverage.setdefault('unresolved',[])
    if message not in unresolved:
        unresolved.append(message)


def _prefetch_cache(ctx, jobs, allow_failure=False):
    """Batch only jobs explicitly authorized by the two prefetch planners.

    Keys match CaptureContext exactly. The caller owns/clears this block-pinned
    cache after each 512-pool/token chunk. None means a confirmed call revert.
    """
    if not getattr(ctx, '_multicall_enabled', True):
        return
    jobs = list(dict.fromkeys((address.lower(), signature, tuple(args))
                             for address, signature, args in jobs))
    jobs = [job for job in jobs if job not in ctx._call_cache]
    if not jobs:
        return
    with ctx._multicall_lock:
        if ctx._multicall_verified is None:
            code = ctx.code(MC3_ADDRESS)
            ctx._multicall_verified = (
                len(code) == 2 + MC3_RUNTIME_BYTES * 2
                and '0x' + keccak256(bytes.fromhex(code[2:])).hex() == MC3_RUNTIME_HASH)
        verified = ctx._multicall_verified
    if not verified:
        return
    def chunks():
        offset = 0
        while offset < len(jobs):
            size = max(1, min(1024, int(ctx._multicall_batch)))
            chunk = jobs[offset:offset+size]
            offset += len(chunk)
            yield chunk

    def fetch(chunk):
        try:
            values = _mc3_chunk(ctx, chunk, allow_failure)
        except RPCError as exc:
            if allow_failure or not exc.is_revert or ctx.rpc.abort.is_set():
                raise
            values = _mc3_chunk(ctx, chunk, True)
        if len(values) != len(chunk):
            raise CaptureError('Prefetch returned an incomplete result batch')
        return chunk, values

    for chunk, values in bounded_map(fetch, chunks(), 4):
        ctx._call_cache.update(zip(chunk, values))


_FLAP_REPORTING_FACTORY = '0x0d1ebb179cdbca88d74c923c4255cb2b17474afd'
_FLAP_REPORTING_BEACON = '0x62bae055f7d14eb73e333e6c2d31daac6c2f592e'
_FLAP_REPORTING_IMPLEMENTATION = '0xf9adbaff5610ffce26855747049c69973a8176e5'
_FLAP_REPORTING_HASHES = {
    _FLAP_REPORTING_FACTORY: '0xae7fa15c53c54588ad89244ef4c1e9a24b751badb91b27530968ad742f20cc92',
    _FLAP_REPORTING_BEACON: '0x92eae87549a7f8a7e19128739071276af5ecf574b1e02cc8121c47c916f3b40e',
    _FLAP_REPORTING_IMPLEMENTATION: '0x0f7f758eadd7b98fd14a0fc474587fcc16262dba267db49a93d68944fff41926',
}
_FLAP_REPORTING_DEPLOYMENT = {
    'number': 22139022,
    'hash': '0x8e7c07e7fef925160932e7a14e1eb7d1d817a11376a1a0cd09cefbe72822145d',
    'transaction': '0x578bade084be67a9722e8bcc1ce7472ca1578ab1ebbb07e407d0927c172756e3',
}


def synthetic_flap_pools(ctx, pools):
    """Exclude authenticated V2-shaped reporting proxies, not the Portal venue.

    This is a runtime-bytecode profile, NOT a verified Solidity source claim.
    The reviewed implementation has a closed dispatcher, no swap/fallback,
    and no external calls except recoverToken's balanceOf/transfer to a fixed
    recovery recipient. Portal-only mutators report reserves and V2 events.
    The factory's getPair is a plain mapping getter; only createPair writes it,
    deploying fixed BeaconProxy initcode with this beacon and the Flap Portal.
    Complete beacon history plus deployment/current runtime hashes establish
    the implementation never changed, so no old implementation could rewrite
    an individual proxy's beacon slot. This relies on complete provider logs.
    """
    candidates = [p for p in pools if p.get('family') == 'v2'
                  and p.get('factory') == _FLAP_REPORTING_FACTORY]
    if not candidates:
        return {}
    for pool in candidates:
        pool.pop('venue_eligibility', None)
    proof = {'verified': False, 'block_hash': ctx.block_hash,
             'basis': 'independent_runtime_bytecode_review',
             'solidity_source_verified': False,
             'factory': _FLAP_REPORTING_FACTORY, 'beacon': _FLAP_REPORTING_BEACON,
             'implementation': _FLAP_REPORTING_IMPLEMENTATION,
             'runtime_hashes': dict(_FLAP_REPORTING_HASHES),
             'assumptions': ['complete_canonical_beacon_event_history',
                             'standard_evm_contract_code_and_storage_semantics'],
             'semantics': 'non_executable_v2_reporting_proxy_for_flap_portal',
             'sources': ['https://robinhoodchain.blockscout.com/address/' + a + '?tab=contract'
                         for a in _FLAP_REPORTING_HASHES]}
    ctx._flap_reporting_proof = proof
    if ctx.block_number < _FLAP_REPORTING_DEPLOYMENT['number']:
        proof['unresolved'] = 'snapshot_precedes_profile_deployment'
        return {}
    if any(ctx.codehash(a) != digest for a, digest in _FLAP_REPORTING_HASHES.items()):
        proof['unresolved'] = 'current_runtime_hash_mismatch'
        return {}
    pointer = ctx.try_call(_FLAP_REPORTING_BEACON, 'implementation()')
    expected_pointer = '0x' + bytes(12).hex() + _FLAP_REPORTING_IMPLEMENTATION[2:]
    if pointer != expected_pointer:
        proof['unresolved'] = 'current_beacon_implementation_mismatch'
        return {}
    logs = list(ctx.get_logs({'address': _FLAP_REPORTING_BEACON}, 0, ctx.block_number))
    ownership = '0x' + keccak256(b'OwnershipTransferred(address,address)').hex()
    recipient = '0xa4a727e0918cf9b39639fc4cb7d742d39c5352a4'
    transfers = [(NATIVE, _FLAP_REPORTING_FACTORY), (_FLAP_REPORTING_FACTORY, recipient)]
    if len(logs) != 2 or any(
            log.get('blockHash') != _FLAP_REPORTING_DEPLOYMENT['hash']
            or log.get('transactionHash') != _FLAP_REPORTING_DEPLOYMENT['transaction']
            or log.get('topics') != [ownership, '0x' + bytes(12).hex() + before[2:],
                                    '0x' + bytes(12).hex() + after[2:]]
            or log.get('data') != '0x'
            for log, (before, after) in zip(logs, transfers)):
        proof['unresolved'] = 'beacon_lineage_differs_from_reviewed_no_upgrade_history'
        return {}
    deployment_ref = {'blockHash': _FLAP_REPORTING_DEPLOYMENT['hash'], 'requireCanonical': True}
    initial = ctx.rpc.batch([
        ('eth_call', [{'to': _FLAP_REPORTING_BEACON, 'data': encode_call('implementation()')}, deployment_ref]),
        *[('eth_getCode', [a, deployment_ref]) for a in _FLAP_REPORTING_HASHES],
    ])
    if (len(initial) != 4 or initial[0] != expected_pointer
            or any(not _is_hex(code) or '0x' + keccak256(bytes.fromhex(code[2:])).hex() != digest
                   for code, digest in zip(initial[1:], _FLAP_REPORTING_HASHES.values()))):
        proof['unresolved'] = 'deployment_runtime_or_initial_implementation_mismatch'
        return {}
    proof.update(verified=True, deployment=dict(_FLAP_REPORTING_DEPLOYMENT),
                 beacon_events=logs, candidate_count=len(candidates), authenticated_pairs=0)
    excluded, last_progress = {}, time.monotonic()
    candidates = [p for p in candidates if not p.get('discovery_error')
                  and len(p.get('tokens', [])) == 2
                  and all(_is_hex(a, 20) and a != NATIVE for a in p['tokens'])
                  and int(p['tokens'][0], 16) < int(p['tokens'][1], 16)]
    for offset in range(0, len(candidates), 1024):
        chunk = candidates[offset:offset + 1024]
        jobs = [(_FLAP_REPORTING_FACTORY, 'getPair(address,address)', tuple(p['tokens'])) for p in chunk]
        _prefetch_cache(ctx, jobs, allow_failure=True)
        values = ctx.calls(jobs, allow_failure=True)
        if len(values) != len(chunk):
            raise CaptureError('Missing synthetic-pair membership results')
        for pool, job, raw in zip(chunk, jobs, values):
            ctx._call_cache.pop(job, None)
            if raw != '0x' + bytes(12).hex() + pool['address'][2:]:
                continue
            excluded[pool['pool_id']] = 'non_executable_flap_reporting_proxy'
            pool['venue_eligibility'] = {
                'complete': True, 'eligible': False, 'block_hash': ctx.block_hash,
                'reason': 'non_executable_flap_reporting_proxy',
                'proof_reference': 'snapshot.flap_reporting_proxy_proof',
                'membership': {'method': 'getPair(address,address)', 'result': raw},
            }
        if time.monotonic() - last_progress > 20 or offset + len(chunk) == len(candidates):
            say(f'Synthetic Flap pair authentication {offset + len(chunk):,}/{len(candidates):,}')
            last_progress = time.monotonic()
    proof['authenticated_pairs'] = len(excluded)
    return excluded


def prefetch_pools(ctx, pools):
    """Prefetch canonical V2/V3/V4/Pons getters across one bounded pool chunk.

    Canonical factory/profile membership authorizes documented core storage
    getters. It does not certify custom implementations or token behavior.
    balanceOf is coalesced under the exporter's ordinary-ERC20, caller-independent
    getter assumption; --no-multicall opts out. Other families use their adapters.
    Canonical constant-product adapters should skip metadata()/stable() probes.
    """
    pools = list(pools)
    if len(pools) > 512:
        raise CaptureError('Prefetch requires chunks of at most 512 pools')
    _virtuals_prefetch(ctx, pools)
    for pool in pools:
        ctx._call_cache.update(pool.get('_authentication_calls', {}))
    canonical_pairs = []
    membership_jobs = []
    for pool in pools:
        profile = PAIR_FACTORY_PROFILES.get(pool.get('factory'), {})
        if (pool.get('family') != 'v2' or pool.get('discovery_error')
                or profile.get('model') not in ('uniswap_v2', 'pancakeswap_v2', 'sushiswap_v2')
                or len(pool.get('tokens', [])) != 2):
            continue
        job = (pool['factory'].lower(), 'getPair(address,address)', tuple(pool['tokens']))
        canonical_pairs.append((pool, job))
        membership_jobs.append(job)
    _prefetch_cache(ctx, membership_jobs)
    for pool, job in canonical_pairs:
        if job not in ctx._call_cache:
            continue
        value = ctx._call_cache[job]
        if value is None:
            continue
        try:
            authenticated = _pair_address(value) == pool['address'].lower()
        except CaptureError:
            authenticated = False
        if authenticated:
            pool['authenticated'] = True
        else:
            pool['discovery_error'] = 'Canonical V2 factory membership mismatch'

    jobs = []
    for pool in pools:
        if pool.get('authenticated') is not True or pool.get('discovery_error'):
            continue
        family, address = pool['family'], pool['address'].lower()
        parameters = pool.get('parameters', {})
        tokens, factory = pool.get('tokens', []), pool.get('factory')
        history_address, history_prefix = None, ()
        if family == 'v2':
            profile = PAIR_FACTORY_PROFILES.get(factory, {})
            if profile.get('model') not in ('uniswap_v2', 'pancakeswap_v2', 'sushiswap_v2'):
                continue
            jobs.extend((address, signature, ()) for signature in
                        ('token0()', 'token1()', 'getReserves()', 'factory()'))
            jobs.append((factory, 'getPair(address,address)', tuple(tokens)))
        elif family == 'v3' and cl_factory_profile(pool) is not None:
            if factory == RAMSES_V3_FACTORY:
                try:
                    ramses_verify_pool(ctx, pool)
                except CaptureError:
                    continue  # Direct adapter preserves core state and explicit mismatch.
            jobs.extend((address, signature, ()) for signature in
                        ('slot0()', 'liquidity()', 'fee()', 'tickSpacing()',
                         'token0()', 'token1()', 'factory()',
                         'feeGrowthGlobal0X128()', 'feeGrowthGlobal1X128()'))
            jobs.append(cl_membership_job(pool))
            history_address = address
        elif family == 'v4' and address in CL_STATE_VIEWS:
            view = CL_STATE_VIEWS[address]
            if parameters.get('state_view', view).lower() != view.lower():
                continue
            pool_key = pool['pool_key'].lower()
            jobs.append((view, 'poolManager()', ()))
            jobs.extend((view, signature, (pool_key,)) for signature in
                        ('getSlot0(bytes32)', 'getLiquidity(bytes32)',
                         'getFeeGrowthGlobals(bytes32)'))
            history_address, history_prefix = view, (pool_key,)
        else:
            continue
        if family in ('v2', 'v3'):
            jobs.extend((token, 'balanceOf(address)', (address,))
                        for token in tokens if token != NATIVE)
        if history_address is not None:
            history = tick_history_entry(ctx, history_address, history_prefix,
                                         int(parameters['tick_spacing']))
            if history is not None:
                bitmap = 'getTickBitmap(bytes32,int16)' if family == 'v4' else 'tickBitmap(int16)'
                ticks = 'getTickInfo(bytes32,int24)' if family == 'v4' else 'ticks(int24)'
                jobs.extend((history_address, bitmap, history_prefix + (word,))
                            for word in sorted(history['words']))
                jobs.extend((history_address, ticks, history_prefix + (tick,))
                            for tick, balance in sorted(history['ticks'].items()) if balance[0])
    _prefetch_cache(ctx, jobs)
    flap_jobs = []
    for pool in pools:
        if (pool['family'] == 'flap_curve' and pool['address'] == FLAP_PORTAL
                and getattr(ctx, '_flap_caller_independent_verified', False)):
            token = pool['parameters']['launch_token']
            flap_jobs.append((FLAP_PORTAL, 'maxBuyPerOrigin(address)', (token,)))
            for quote in pool.get('tokens', []):
                if quote != token:
                    flap_jobs.append((FLAP_PORTAL, 'getQuoteTokenConfiguration(address)', (quote,)))
    _prefetch_cache(ctx, flap_jobs, allow_failure=True)
    # The documented Pons factory returns _launchedTokens[token] directly:
    # https://github.com/ponsdotdev/pons-labs/blob/main/contractsV2/src/v2/PonsV2LaunchFactory.sol
    # Authenticate its token/curve/quote record before coalescing curve reads.
    pons_claims = []
    for pool in pools:
        if (pool.get('family') != 'pons_curve' or pool.get('factory') != PONS_V2_FACTORY
                or pool.get('discovery_error') or len(pool.get('tokens', [])) != 2):
            continue
        token = pool.get('parameters', {}).get('launch_token', pool['tokens'][0]).lower()
        job = (PONS_V2_FACTORY, 'getLaunchedToken(address)', (token,))
        pons_claims.append((pool, token, job))
    _prefetch_cache(ctx, [job for _, _, job in pons_claims], allow_failure=True)
    pons_jobs = []
    for pool, token, job in pons_claims:
        raw = ctx._call_cache.get(job)
        if raw is None:
            continue
        try:
            launch = _launch_decode(raw, _PONS_LAUNCH_FIELDS)
        except CaptureError:
            continue  # The normal adapter retains its original ABI failure.
        curve = pool['address'].lower()
        quote = launch['pair_token']
        if (not launch['exists'] or launch['token'] != token or launch['curve'] != curve
                or launch['phase'] > 3 or pool['tokens'] != [token, quote]):
            continue
        pool['authenticated'] = True
        pool.setdefault('discovery', {})['pool_identity_validated'] = True
        # These documented getters read storage/immutables or compute reserves;
        # none reads msg.sender. Preserve opening-tax calls in their direct
        # context because that getter varies across historical curve versions.
        pons_jobs.extend((curve, signature, ()) for signature in (
            'getReserves()', 'realQuoteReserve()', 'phantomQuote()', 'sellableTokens()',
            'reservedTokens()', 'readyToGraduate()', 'graduated()', 'feeBps()',
            'creatorTaxBps()', 'graduationThreshold()', 'factory()', 'pairToken()',
            'quoteFeeBalance()', 'creatorTaxBalance()', 'buybackEnabled()'))
        pons_jobs.append((token, 'balanceOf(address)', (curve,)))
        if quote != NATIVE:
            pons_jobs.append((quote, 'balanceOf(address)', (curve,)))
        else:
            pons_jobs.append((MC3_ADDRESS, 'getEthBalance(address)', (curve,)))
    _prefetch_cache(ctx, pons_jobs)


def prefetch_tokens(ctx, tokens):
    """Prefetch metadata under an explicit standard, caller-independent getter
    assumption, and fingerprint runtime code at the same pinned block.
    --no-multicall preserves each original direct-call context.
    """
    tokens = list(dict.fromkeys(tokens))
    if len(tokens) > 512:
        raise CaptureError('Prefetch requires chunks of at most 512 tokens')
    _prefetch_cache(ctx, [(token, signature, ()) for token in tokens if token != NATIVE
                         for signature in ('name()', 'symbol()', 'decimals()', 'totalSupply()')],
                    allow_failure=True)
    contracts = [token for token in tokens if token != NATIVE]
    codes = ctx.rpc.batch([('eth_getCode', [token, ctx.block_ref]) for token in contracts])
    if any(not _is_hex(code) for code in codes):
        raise CaptureError('Malformed token bytecode response')
    ctx._token_code_hashes = {token: '0x' + keccak256(bytes.fromhex(code[2:])).hex()
                              for token, code in zip(contracts, codes)}


# Source-verified Stock.sol and its BeaconProxy/AccessControlsRegistry runtimes.
# The proxy hash includes its immutable beacon address; matching only a getter,
# token name, or EIP-1967 storage slot would not authenticate delegation.
# https://sourcify.dev/server/v2/contract/4663/0xd0601ce157db5bdc3162bbac2a2c8af5320d9eec
_STOCK_PROXY_HASH = '0x6c1fdd40002dcb440c7fff6a84171404d279ccb057803b65826f7546acd65630'
_STOCK_REGISTRY = '0xe10b6f6b275de231345c20d14ab812db62151b00'
_STOCK_REGISTRY_HASH = '0x8b465c0b53a2ba499566e9b4ca67d8c90ed6131743df806a570d156956a7e90e'
_STOCK_IMPLEMENTATION_HASH = '0xdc07e86ee482f99641bdafb9a0d772846b167401e094d90a666b94dbdcd1eec7'
_STOCK_SOURCE = 'https://sourcify.dev/server/v2/contract/4663/0xb35490d6f9163de4f80d88dc75c3516eb64c5ae2'


def capture_stock_state(ctx, address, row):
    if row['runtime_code_hash'] != _STOCK_PROXY_HASH:
        return
    try:
        if ctx.codehash(_STOCK_REGISTRY) != _STOCK_REGISTRY_HASH:
            raise CaptureError('Stock registry runtime does not match verified source')
        implementation = _pair_address(ctx.call(_STOCK_REGISTRY, 'implementation()'))
        if ctx.codehash(implementation) != _STOCK_IMPLEMENTATION_HASH:
            raise CaptureError('Stock implementation runtime does not match verified source')
        state = row['stock_state'] = {
            'source': _STOCK_SOURCE, 'runtime_verified': True,
            'implementation': implementation, 'registry': _STOCK_REGISTRY,
            'paused': None, 'token_paused': None, 'oracle_paused': None,
            'ui_multiplier': None, 'new_ui_multiplier': None, 'effective_at': None,
            'multiplier_denominator': '1000000000000000000', 'affects_raw_balances': False,
        }
        row['transfer_restrictions'] = {
            'paused': None, 'blocklist_registry': _STOCK_REGISTRY,
            'blocklist_getter': 'isBlocked(address)', 'account_status': None,
            'accounts_required': ['from', 'to', 'msg.sender'],
        }
        for field, signature in (
                ('paused', 'paused()'), ('token_paused', 'tokenPaused()'),
                ('oracle_paused', 'oraclePaused()'), ('ui_multiplier', 'uiMultiplier()'),
                ('new_ui_multiplier', 'newUIMultiplier()'), ('effective_at', 'effectiveAt()')):
            try:
                value = _single_word(ctx.call(address, signature))
                state[field] = cl_bool(value) if field.endswith('paused') else str(value)
            except Exception as exc:
                if ctx.rpc.abort.is_set():
                    raise
                row['behavior_errors'].append(field + ': ' + ctx.rpc.redact(exc))
        row['transfer_restrictions']['paused'] = state['paused']
    except Exception as exc:
        if ctx.rpc.abort.is_set():
            raise
        row['behavior_errors'].append('stock_state: ' + ctx.rpc.redact(exc))


def capture_one(ctx,pool):
    dispatch = {
        'v2':capture_v2, 'solidly':capture_v2,
        'v3':capture_v3, 'slipstream':capture_v3, 'v4':capture_v4,
        'dlmm':capture_dlmm, 'ekubo':capture_ekubo, 'algebra':capture_algebra,
        'native_wrapper':capture_wrapper,
    }
    dispatch.update(globals().get('LAUNCH_CAPTURE_ADAPTERS',{}))
    dispatch.update(dict.fromkeys(('curve_stable_ng', 'curve_twocrypto', 'curve_tricrypto',
                                  'infinity_cl', 'metric', 'balancer_v3'), supplemental.capture_state))
    try:
        if pool.get('discovery_error'):
            raise CaptureError(pool['discovery_error'])
        adapter = dispatch.get(pool['family'])
        if adapter is None:
            raise CaptureError('No state adapter for this creation layout')
        result = adapter(ctx,pool)
        if not isinstance(result,dict) or 'state' not in result or 'coverage' not in result:
            raise CaptureError('State adapter did not return its required result envelope')
        # V3-shaped getters alone are not proof of a random fork's pricing math.
        if pool['family'] in ('v3','slipstream'):
            profile = cl_factory_profile(pool)
            result['implementation_profile'] = profile
            if profile is None:
                _append_unresolved(result,'unverified_v3_or_slipstream_pricing_implementation')
            elif pool['family'] == 'v3':
                member = ctx.call(*cl_membership_job(pool))
                if _single_word(member) != int(pool['address'],16):
                    raise CaptureError('V3 factory registry membership mismatch')
        result.setdefault('dependencies',[])
        result.setdefault('activity_dependencies',[])
        pool.update(result)
        pool['implementation'] = {
            'runtime_code_hash':None,
            'runtime_independently_matched_to_source':False,
            'profile':result.get('implementation_profile'),
            **result.get('implementation', {}),
        }
        if pool.get('_ramses_runtime_verification'):
            pool['implementation'].update(pool['_ramses_runtime_verification'])
    except Exception as exc:
        if ctx.rpc.abort.is_set():
            raise CaptureError('Pinned snapshot capture aborted: '+ctx.rpc.redact(exc)) from None
        pool['state'] = None
        pool['coverage'] = {'complete':False,'scope':'local_swap_quote','unresolved':[ctx.rpc.redact(exc)],
                            'state_capture_failed':True}
        pool.setdefault('dependencies',[])
        pool.setdefault('activity_dependencies',[])
    return pool


def decode_metadata_text(raw):
    data = bytes.fromhex(raw[2:])
    if len(data) == 32:
        payload = data.rstrip(b'\x00')
    else:
        if len(data) < 64:
            raise CaptureError('Malformed metadata string ABI')
        offset = int.from_bytes(data[:32],'big')
        if offset % 32 or offset+32 > len(data):
            raise CaptureError('Invalid metadata string offset')
        size = int.from_bytes(data[offset:offset+32],'big')
        if size > 65536 or offset+32+size > len(data):
            raise CaptureError('Invalid or oversized token metadata')
        payload = data[offset+32:offset+32+size]
    return payload.decode('utf-8',errors='replace')


def capture_token(ctx,address):
    if address == NATIVE:
        return {'record_type':'token','id':f'{CHAIN_ID}:{NATIVE}','chain_id':CHAIN_ID,
                'block_number':ctx.block_number,'block_hash':ctx.block_hash,'address':NATIVE,
                'name':'Ether','symbol':'ETH','decimals':'18','kind':'native',
                'total_supply':None,'runtime_code_hash':None,'metadata_errors':[],
                'transfer_model':'native','transfer_model_verified':True,
                'transfer_fees':{'buy':'0','sell':'0','transfer':'0'},
                'transfer_restrictions':None,'stock_state':None,'behavior_errors':[]}
    row = {'record_type':'token','id':f'{CHAIN_ID}:{address}','chain_id':CHAIN_ID,
           'block_number':ctx.block_number,'block_hash':ctx.block_hash,'address':address,
           'kind':'erc20','name':None,'symbol':None,'decimals':None,'total_supply':None,
           'runtime_code_hash':None,'metadata_errors':[],'raw_metadata':{},
           'transfer_model':'unknown','transfer_model_verified':False,
           'transfer_fees':{'buy':None,'sell':None,'transfer':None},
           'transfer_restrictions':None,'stock_state':None,'behavior_errors':[]}
    try:
        row['runtime_code_hash'] = getattr(ctx, '_token_code_hashes', {}).get(address)
        if row['runtime_code_hash'] is None:
            row['runtime_code_hash'] = ctx.codehash(address)
        capture_stock_state(ctx, address, row)
    except Exception as exc:
        if ctx.rpc.abort.is_set():
            raise
        row['behavior_errors'].append('runtime: ' + ctx.rpc.redact(exc))
    for field,signature in (('name','name()'),('symbol','symbol()'),('decimals','decimals()'),('total_supply','totalSupply()')):
        try:
            raw = ctx.try_call(address,signature)
            row['raw_metadata'][field] = raw
            if raw is None:
                row['metadata_errors'].append(field+': unavailable')
            elif field in ('name','symbol'):
                row[field] = decode_metadata_text(raw)
            else:
                value = _single_word(raw)
                if field == 'decimals' and value > 255:
                    raise CaptureError('decimals exceeds uint8')
                row[field] = str(value)
        except Exception as exc:
            if ctx.rpc.abort.is_set():
                raise
            row['metadata_errors'].append(field+': '+ctx.rpc.redact(exc))
    return row


def uniform_pool_state(pool):
    """Expose common slots without changing an adapter's arithmetic or units.

    This is an export-only projection. Capture adapters keep their native state.
    Arrays retain protocol token/tick/bin order. Fields not promoted into a
    common slot remain verbatim in parameters, including completeness evidence.
    Decimal-string conversion belongs to the existing normalized() serializer.
    """
    source = pool.get('state')
    native = dict(source) if isinstance(source, dict) else {}
    common = {
        'reserves': None, 'balances': None,
        'price': {'value': None, 'encoding': None},
        'liquidity': None, 'fees': {}, 'ticks': None, 'bins': None,
        'parameters': native, 'extensions': {},
    }
    if source is not None and not isinstance(source, dict):
        native['unrecognized_native_state'] = source
        return common
    for field in ('reserves', 'balances', 'liquidity', 'ticks', 'bins'):
        if field in native:
            common[field] = native.pop(field)
    # Algebra tracked reserves and actual balances have different meanings.
    if 'tracked_reserves' in native and common['reserves'] is None:
        common['reserves'] = native.pop('tracked_reserves')
    if 'actual_token_balances' in native and common['balances'] is None:
        common['balances'] = native.pop('actual_token_balances')
    if (pool.get('family') == 'pons_curve'
            and 'token_reserve' in native and 'quote_reserve' in native):
        reserve_roles = {native.get('launch_token'): 'token_reserve',
                         native.get('quote_asset'): 'quote_reserve'}
        tokens = pool.get('tokens', [])
        if (len(tokens) == 2 and len(set(tokens)) == 2
                and all(token in reserve_roles for token in tokens)):
            common['reserves'] = [native[reserve_roles[token]] for token in tokens]
            native.pop('token_reserve')
            native.pop('quote_reserve')
    # Pons names its balances by role. Align them with the exported token IDs.
    balances = common['balances']
    if isinstance(balances, dict):
        roles = {native.get('launch_token'): 'token',
                 native.get('quote_asset'): 'quote'}
        tokens = pool.get('tokens', [])
        if (pool.get('family') == 'pons_curve' and len(tokens) == 2
                and set(balances) == {'token', 'quote'}
                and all(token in roles for token in tokens)
                and len(set(tokens)) == 2):
            common['balances'] = [balances[roles[token]] for token in tokens]
        else:
            native['balances'] = balances
            common['balances'] = None
    if 'sqrt_price_x96' in native:
        common['price'] = {'value': native.pop('sqrt_price_x96'),
                           'encoding': 'sqrt_price_x96'}
    elif isinstance(native.get('sqrt_price'), dict):
        # Preserve Ekubo's complete native record, including its exact X128
        # expansion; converting its uint96 encoding to Q96 would lose precision.
        price = native['sqrt_price']
        common['price'] = {'value': price.get('raw'),
                           'encoding': price.get('encoding')}
    elif 'price' in native:
        common['price'] = {'value': native['price'],
                           'encoding': ('flap_getTokenV7_price_raw'
                                        if pool.get('family') == 'flap_curve'
                                        else 'adapter_native_unspecified')}
    # Native names preserve denominators, directional fees, tax context and
    # dynamic-fee inputs. No effective fee is synthesized from these values.
    for field in ('fee', 'fee_pips', 'fee_denominator', 'configured_fee',
                  'dynamic_fee', 'lp_fee_pips', 'protocol_fee_packed',
                  'protocol_fee_pips', 'effective_fee_pips_before_hooks',
                  'protocol_fee_denominator', 'factory_protocol_fee_pips',
                  'fee_mutable', 'gross_fee_growth_global_x128',
                  'unstaked_fee_pips', 'static_fees', 'variable_fees',
                  'fee_precision', 'protocol_fees', 'fee_bps',
                  'creator_tax_bps', 'opening_tax', 'tax'):
        if field in native:
            common['fees'][field] = native.pop(field)
    for field in ('hooks', 'hook_permissions', 'swap_fee_module', 'plugin',
                  'extension_state', 'extension'):
        if field in native:
            common['extensions'][field] = native.pop(field)
    return common


def pool_record(pool, ctx, activity, selection):
    """Keep conditional pool inputs separate from executable swap support."""
    profile = pool.get('implementation_profile') or {}
    native = pool.get('state')
    state = native if isinstance(native, dict) else {}
    coverage = pool.get('coverage') or {
        'complete': False, 'unresolved': ['state_not_captured']}
    missing = list(coverage.get('unresolved') or [])
    if not isinstance(native, dict):
        missing.append('state_not_captured' if native is None else 'invalid_native_state_shape')
    if state.get('local_simulation_supported') is False:
        missing.append('adapter_reports_local_simulation_unsupported')
    if not coverage.get('complete') and not missing:
        missing.append('adapter_did_not_establish_complete_quote_state')
    missing = list(dict.fromkeys(missing))
    pool_state_supported = bool(coverage.get('complete')) and not missing
    execution_missing = ['transaction_context_and_token_behavior_not_verified']
    model = state.get('model') or state.get('adapter') or pool['family']
    return {
        'record_type': 'pool', 'id': pool['pool_id'], 'chain_id': CHAIN_ID,
        'block_number': ctx.block_number, 'block_hash': ctx.block_hash,
        'type': pool['family'],
        'protocol': profile.get('protocol') or state.get('model') or pool['family'],
        'address': pool['address'], 'factory': pool.get('factory'),
        'key': pool['pool_key'],
        'tokens': [f'{CHAIN_ID}:{address}' for address in pool.get('tokens', [])],
        'graph_tokens': [f'{CHAIN_ID}:{address}' for address in
                         benchmark_tokens(pool, getattr(ctx, 'merge_native', False))],
        'model': {'id': model, 'version': state.get('source_version')
                  or state.get('adapter_source_commit')},
        'parameters': normalized(pool.get('parameters', {})),
        'state': normalized(uniform_pool_state(pool)),
        'quote': {'supported': False, 'scope': 'exact_swap_execution',
                  'pool_state_supported': pool_state_supported,
                  'pool_state_missing': missing,
                  'missing': missing + execution_missing,
                  'assumptions': coverage.get('assumptions', [])},
        'dependencies': normalized(pool.get('dependencies', [])),
        'implementation': normalized(pool.get('implementation', {})),
        'creation': pool.get('creation'), 'discovery': pool.get('discovery', {}),
        'coverage': normalized(coverage), 'activity': normalized(activity),
        'selection': selection, 'discovery_error': pool.get('discovery_error'),
        'venue_eligibility': normalized(pool.get('venue_eligibility')),
    }


def _write_line(stream,row,digest=None):
    data = (json.dumps(row,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
    stream.write(data)
    if digest is not None:
        digest.update(data)


def deduplicate_bytecode(value,catalog):
    """Keep shared hook/manager code once in the pools file's snapshot row."""
    if isinstance(value,list):
        return [deduplicate_bytecode(item,catalog) for item in value]
    if not isinstance(value,dict):
        return value
    output = {}
    for name,item in value.items():
        if name in ('code','runtime_code','bytecode') and _is_hex(item):
            digest = '0x'+keccak256(bytes.fromhex(item[2:])).hex()
            catalog[digest] = item
            output[name+'_reference'] = digest
        else:
            output[name] = deduplicate_bytecode(item,catalog)
    return output


def pool_state_checkpoint(ctx, pools, *, write=None, done=0):
    """Append chunk commits to the discovery file; restore only durable states."""
    path = Path(ctx.progress_path)
    if write is not None:
        digest = ctx._state_checkpoint_digest
        with path.open('ab') as stream:
            for pool in write:
                public = {key: value for key, value in pool.items() if not key.startswith('_')}
                _write_line(stream, {'record_type': 'pool_capture', 'pool': public}, digest)
            _write_line(stream, {'record_type': 'state_cursor', 'pool_rows': done,
                'sha256_before_cursor': digest.hexdigest()}, digest)
            stream.flush()
            os.fsync(stream.fileno())
        return
    identities = hashlib.sha256()
    by_id = {pool['pool_id']: pool for pool in pools}
    for ident, pool in sorted(by_id.items()):
        identities.update(json.dumps([ident, pool['family'], pool.get('factory'),
            pool.get('tokens'), pool.get('parameters')], sort_keys=True,
            separators=(',', ':')).encode() + b'\n')
    expected = {'record_type': 'state_progress', 'chain_id': CHAIN_ID,
        'block_number': ctx.block_number, 'block_hash': ctx.block_hash,
        'pool_set_sha256': identities.hexdigest(),
        'exporter_sha256': hashlib.sha256(Path(__file__).read_bytes()
            + inspect.getsource(supplemental).encode()).hexdigest(),
        'call_gas': ctx.call_gas, 'multicall_enabled': getattr(ctx, '_multicall_enabled', True)}
    digest = hashlib.sha256()
    offset = getattr(ctx, '_state_progress_offset', None)
    if offset is None:
        with path.open('ab') as stream:
            ctx._state_progress_offset = stream.tell()
            _write_line(stream, expected, digest)
            stream.flush()
            os.fsync(stream.fileno())
        ctx._state_checkpoint_digest = digest
        return set()
    with path.open('rb+') as stream:
        stream.seek(offset)
        first = stream.readline()
        if not first.endswith(b'\n') or json.loads(first) != expected:
            raise CaptureError('Pool state checkpoint target, pool set, or exporter differs')
        digest.update(first)
        start = committed_end = stream.tell()
        committed_digest, rows, committed_rows = digest.copy(), 0, 0
        while True:
            line = stream.readline()
            if not line or not line.endswith(b'\n'):
                break
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError):
                raise CaptureError('Pool state checkpoint contains malformed committed data') from None
            if not isinstance(row, dict):
                raise CaptureError('Pool state checkpoint record is not an object')
            if row.get('record_type') == 'pool_capture':
                rows += 1
                digest.update(line)
            elif row.get('record_type') == 'state_cursor':
                if (row.get('pool_rows') != rows
                        or row.get('sha256_before_cursor') != digest.hexdigest()):
                    raise CaptureError('Pool state checkpoint count or checksum mismatch')
                digest.update(line)
                committed_end, committed_digest, committed_rows = stream.tell(), digest.copy(), rows
            else:
                raise CaptureError('Invalid pool state checkpoint record')
        restored = set()
        stream.seek(start)
        while stream.tell() < committed_end:
            row = json.loads(stream.readline())
            if row.get('record_type') != 'pool_capture':
                continue
            pool = row.get('pool', {})
            ident = pool.get('pool_id')
            original = by_id.get(ident, {})
            family_matches = pool.get('family') == original.get('family')
            if (original.get('family') == 'v2' and pool.get('family') == 'solidly'
                    and 'stable' in pool.get('parameters', {})
                    and type(pool['parameters']['stable']) is bool):
                family_matches = True  # Verified getters can resolve PairCreated's shared ABI.
            if (ident not in by_id or ident in restored or not isinstance(pool.get('coverage'), dict)
                    or 'state' not in pool or pool_identity(pool) != ident
                    or not family_matches or pool.get('factory') != original.get('factory')
                    or pool.get('creation') != original.get('creation')
                    or any(key.startswith('_') for key in pool)):
                raise CaptureError('Invalid restored pool state identity or envelope')
            by_id[ident].update(pool)
            restored.add(ident)
        if len(restored) != committed_rows:
            raise CaptureError('Pool state checkpoint duplicate or missing records')
        stream.seek(committed_end)
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    ctx._state_checkpoint_digest = committed_digest
    say(f'Restored {len(restored):,}/{len(pools):,} durably captured pool states')
    return restored


def _snapshot_file_info(path):
    """Verify a completed publication without loading its data rows into RAM."""
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        line = stream.readline()
        header = json.loads(line)
        if not line.endswith(b'\n') or header.get('record_type') != 'snapshot':
            raise CaptureError('Snapshot publication has no complete header')
        digest.update(line)
        rows = 0
        for line in stream:
            if not line.endswith(b'\n'):
                raise CaptureError('Snapshot publication has a truncated row')
            row = json.loads(line)
            if row.get('record_type') == 'summary':
                kind = header.get('file_kind')
                if (row.get('write_complete') is not True or stream.read(1)
                        or row.get('capture_id') != header.get('capture_id')
                        or row.get('file_kind') != kind
                        or row.get('sha256_before_summary') != digest.hexdigest()
                        or row.get('pool_rows' if kind == 'pools' else 'token_rows') != rows):
                    raise CaptureError('Snapshot publication summary or checksum mismatch')
                return header, row
            if row.get('record_type') != ('pool' if header.get('file_kind') == 'pools' else 'token'):
                raise CaptureError('Snapshot publication has an unexpected row kind')
            rows += 1
            digest.update(line)
    raise CaptureError('Snapshot publication has no complete summary')


def finish_pending_snapshot(out, block_number=DEFAULT_BLOCK):
    """Recover a crash during the two final renames; retain progress until ready."""
    out = Path(out)
    targets = [out / name for name in ('pools.jsonl', 'tokens.jsonl')]
    pending = [out / ('.' + path.name + '.pending') for path in targets]
    if not any(path.exists() for path in pending):
        return None
    candidates = [temporary if temporary.exists() else target
                  for target, temporary in zip(targets, pending)]
    try:
        infos = [_snapshot_file_info(path) for path in candidates]
    except (CaptureError, OSError, ValueError, UnicodeError):
        # An interrupted serialization still has both original progress files.
        originals_are_progress = True
        for target in targets:
            try:
                with target.open('rb') as stream:
                    originals_are_progress &= json.loads(stream.readline()).get('record_type') == 'capture_progress'
            except (OSError, ValueError, UnicodeError):
                originals_are_progress = False
        if not originals_are_progress:
            raise CaptureError('Interrupted final publication cannot be safely recovered') from None
        for temporary in pending:
            temporary.unlink(missing_ok=True)
        return None
    first_header, first_summary = infos[0]
    second_header, second_summary = infos[1]
    if (first_header.get('chain_id') != CHAIN_ID
            or first_header.get('block_number') != block_number
            or first_header.get('schema_version') != SCHEMA_VERSION
            or (block_number == DEFAULT_BLOCK and first_header.get('block_hash') != DEFAULT_BLOCK_HASH)
            or any(first_header.get(key) != second_header.get(key) for key in
            ('capture_id', 'chain_id', 'block_number', 'block_hash', 'schema_version'))
            or {key: value for key, value in first_summary.items() if key not in ('file_kind', 'sha256_before_summary')}
            != {key: value for key, value in second_summary.items() if key not in ('file_kind', 'sha256_before_summary')}):
        raise CaptureError('Pending snapshot publications do not match')
    for target, temporary in zip(targets, pending):
        if temporary.exists():
            os.replace(temporary, target)
    directory = os.open(out, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return first_summary


def export_snapshot(ctx,header,receipts,args):
    ctx.merge_native = getattr(args, 'merge_native', False)
    registry = discover_registry(ctx)
    for pool in supplemental.discover_curve(ctx):
        _merge_discovery_claim(registry, pool)
    discovered_candidates = len(registry)
    pruning_reason_counts = Counter()

    def release_pruned(retained):
        nonlocal registry
        if not args.keep_pruned:
            pruning_reason_counts.update(excluded.values())
            excluded.clear()
            registry = {pool['pool_id']: pool for pool in retained}
    say(f'Discovery complete: {len(registry):,} candidates at block {ctx.block_number:,}')
    say('Discovered families: '+json.dumps(dict(Counter(p['family'] for p in registry.values())),sort_keys=True))
    bulk_prepare_launch(ctx, list(registry.values()))
    if not args.no_wrap:
        wrap = wrapper_pool()
        registry[wrap['pool_id']] = wrap
        discovered_candidates += 1
    # Missing identities disable topology pruning. Non-pool reporting records
    # are the only non-topological exclusion; liquidity never controls selection.
    excluded = {}
    if not args.no_prune:
        reporting = synthetic_flap_pools(ctx, registry.values())
        excluded.update(reporting)
        say(f'Excluded {len(reporting):,} non-executable Flap reporting proxies')
    candidates = [pool for ident, pool in registry.items() if ident not in excluded]
    initial_pruning_safe = all(topology_resolved(pool) for pool in candidates)
    pre_keep,topology_excluded = (set(registry),{}) if args.no_prune else cycle_selection(candidates, ctx.merge_native)
    excluded.update(topology_excluded)
    jobs = [pool for ident,pool in registry.items() if ident in pre_keep]
    release_pruned(jobs)
    del candidates, pre_keep, topology_excluded
    say(f'Capturing {len(jobs):,} pools after topology pruning of the resolved graph')
    authenticate_cl_pools(ctx, jobs)
    say('Reading liquidity history for complete initialized-tick discovery')
    build_tick_history(ctx, jobs)
    # Restored chunks retain their per-pool proof, but context-only deployment
    # evidence must also be reconstructed for the final snapshot header.
    if any(pool.get('factory') == _VIRTUALS_FACTORY for pool in jobs):
        _virtuals_profile(ctx)
    restored = pool_state_checkpoint(ctx, jobs)
    captured = {pool['pool_id']: pool for pool in jobs if pool['pool_id'] in restored}
    done = len(restored)
    last_progress = time.monotonic()
    for offset in range(0, len(jobs), 512):
        chunk = [pool for pool in jobs[offset:offset+512] if pool['pool_id'] not in restored]
        if not chunk:
            continue
        ctx._call_cache.clear()
        prefetch_pools(ctx, chunk)
        for pool in bounded_map(lambda p:capture_one(ctx,p),chunk,args.workers):
            captured[pool['pool_id']] = pool
            done += 1
            if time.monotonic()-last_progress > 20 or done == len(jobs):
                say(f'Pool state {done:,}/{len(jobs):,}')
                last_progress = time.monotonic()
        for pool in chunk:
            for field in [key for key in pool if key.startswith('_')]:
                pool.pop(field, None)
        pool_state_checkpoint(ctx, jobs, write=chunk, done=done)
    ctx._call_cache.clear()
    active = list(captured.values())
    final_pruning_safe = all(topology_resolved(pool) for pool in active)
    final_keep,post_reasons = ({pool['pool_id'] for pool in active},{}) if args.no_prune else cycle_selection(active, ctx.merge_native)
    excluded.update(post_reasons)
    release_pruned([pool for pool in active if pool['pool_id'] in final_keep])
    # Unknown layouts/semantics remain visible, with coverage.complete=false.
    output_ids = set(registry) if args.keep_pruned else final_keep
    output_pools = [registry[ident] for ident in sorted(output_ids)]
    for pool in output_pools:
        if 'coverage' not in pool:
            pool['coverage'] = {'complete':False,'scope':'local_swap_quote','unresolved':['state_read_skipped_for_topologically_pruned_pool']}
            pool['state'] = None
    activity = build_activity_index(output_pools,receipts,CHAIN_ID)
    tokens = {address for pool in output_pools for address in pool.get('tokens',[])}
    if ctx.merge_native and WETH in tokens:
        tokens.add(NATIVE)  # Every graph_tokens ID must also have a token record.
    tokens = sorted(tokens)
    say(f'Capturing metadata for {len(tokens):,} tokens')
    token_rows = []
    for offset in range(0,len(tokens),512):
        chunk = tokens[offset:offset+512]
        ctx._call_cache.clear()
        prefetch_tokens(ctx,chunk)
        token_rows.extend(bounded_map(lambda token:capture_token(ctx,token),chunk,args.workers))
    ctx._call_cache.clear()
    token_rows.sort(key=lambda row:row['address'])
    code_catalog = {}
    for pool in output_pools:
        pool['dependencies'] = deduplicate_bytecode(pool.get('dependencies',[]),code_catalog)
        pool['state'] = deduplicate_bytecode(pool.get('state'),code_catalog)
    final_header = ctx.raw('eth_getBlockByNumber',[hex(ctx.block_number),False])
    if not final_header or final_header['hash'].lower() != ctx.block_hash:
        raise CaptureError('Canonical block changed during capture; no complete files will be published')
    if ctx.rpc.abort.is_set():
        raise CaptureError('Fatal RPC failure prevents export')

    capture_id = f'{CHAIN_ID}-{ctx.block_number}-{ctx.block_hash[2:10]}-{time.time_ns()}'
    captured_at = datetime.now(timezone.utc).isoformat()
    common = {'record_type':'snapshot','schema_version':SCHEMA_VERSION,'capture_id':capture_id,
              'chain_id':CHAIN_ID,'block_number':ctx.block_number,'block_hash':ctx.block_hash,
              'block_timestamp':ctx.block_timestamp,'captured_at_utc':captured_at,
              'completion_rule':'A matching summary row must be the last line in BOTH files.',
              'normalized_quantities':'decimal strings; raw RPC objects retain hex strings'}
    scope = dict(DISCOVERY_COVERAGE)
    scope['supplemental_creation_signatures'] = list(supplemental.EXTRA_TOPICS)
    scope['curve_registries'] = [factory for factory, _, _ in supplemental.CURVE_FACTORIES]
    scope['extra_discovery'] = globals().get('LAUNCH_DISCOVERY_COVERAGE',None)
    if scope['extra_discovery']:
        scope['known_gaps'] = [
            'Launch protocols other than captured Pons/Flap signatures, and unresolved custom launch behavior.'
            if 'Launch/bonding-curve' in gap else gap for gap in scope.get('known_gaps',[])]
    pool_header = dict(common,
        file_kind='pools', block=header, receipts=receipts, bytecode_by_hash=code_catalog,
        activity_attribution=activity.summary,
        multicall={'enabled':getattr(ctx,'_multicall_enabled',False),
                   'verified_deployment':getattr(ctx,'_multicall_verified',None),
                   'batch_size':getattr(ctx,'_multicall_batch',None),
                   'scope':'documented caller-independent getters; ordinary ERC20 metadata and balances assumed caller-independent'},
        discovery_coverage=scope,
        flap_reporting_proxy_proof=getattr(ctx, '_flap_reporting_proof', None),
        virtuals_pair_proof=getattr(ctx, '_virtuals_proof', None),
        benchmark={'state':'end_of_N','changed_workload':'block_N_activity','replay_N_requires':'state_at_N_minus_1',
                   'quote_context':'captured block timestamp and protocol state',
                   'token_transfer_model':'unknown_unless_explicitly_verified',
                   'graph_token_field':'graph_tokens',
                   'merge_native':ctx.merge_native,
                   'native_alias':{f'{CHAIN_ID}:{WETH}':f'{CHAIN_ID}:{NATIVE}'} if ctx.merge_native else {},
                   'native_alias_scope':'benchmark_only; settlement assets and wrap costs remain distinct',
                   'cycle_rule':'distinct physical pool IDs; multiasset pair projections share state; ignore self edges',
                   'amount_quote_is_not_full_transaction_execution':True},
        pruning={'enabled':not args.no_prune,'scope':'iterative_single_pool_leaf_removal',
                 'unknown_identity_limitation':'Unresolved identities disable topology pruning; undiscovered venues may still add connections',
                 'initial_pruning_safe_after_token_resolution':initial_pruning_safe,
                 'final_topology_pruning_safe':final_pruning_safe,
                 'parallel_pools_preserved':True,'zero_liquidity_pools_preserved':True,
                 'closed_curves_preserved':True,'native_wrap_edge_included':not args.no_wrap and not ctx.merge_native,
                 'pruned_rows_retained':args.keep_pruned,'reason_counts':dict(pruning_reason_counts + Counter(excluded.values()))},
        sources=list(DISCOVERY_SOURCES)+list(supplemental.SOURCES)+list(CL_SOURCES)+list(globals().get('PAIR_SOURCES',[]))+list(globals().get('EXTRA_SOURCES',[]))+list(globals().get('ACTIVITY_SOURCES',[]))+list(globals().get('LAUNCH_SOURCES',[]))+list(globals().get('MC3_SOURCES',[])))
    retained_unresolved = sum(not captured[ident].get('coverage',{}).get('complete',False) for ident in final_keep)
    summary = {'record_type':'summary','schema_version':SCHEMA_VERSION,'capture_id':capture_id,
               'write_complete':True,'all_chain_pool_types_complete':False,
               'exact_swap_simulation_complete':False,
               'retained_adapter_states_complete':retained_unresolved == 0,
               'discovered_candidates':discovered_candidates,'pool_rows':len(output_pools),'selected_pools':len(final_keep),
               'selected_pools_with_unresolved_state':retained_unresolved,'token_rows':len(token_rows),
               'token_metadata_with_errors':sum(bool(row['metadata_errors']) for row in token_rows),
               'by_type':dict(Counter(pool['family'] for pool in output_pools)),
               'rpc_statistics':dict(ctx.rpc.stats), 'history_statistics':dict(ctx.history.stats),
               'capture_seconds_before_writing':round(time.monotonic()-ctx.started_at,3)}
    out = Path(args.out)
    # Temporary files protect the two durable journals until both final files
    # are checksummed. Publication removes them; startup recovers torn renames.
    pool_digest,token_digest = hashlib.sha256(),hashlib.sha256()
    with (out/'.pools.jsonl.pending').open('wb') as stream:
        _write_line(stream,pool_header,pool_digest)
        for pool in output_pools:
            keep = pool['pool_id'] in final_keep
            selection = {'keep':keep,'reason':None if keep else excluded.get(pool['pool_id'],'not_selected')}
            row = pool_record(pool,ctx,activity.get(pool['pool_id'],empty_pool_activity()),selection)
            _write_line(stream,row,pool_digest)
        _write_line(stream,dict(summary,file_kind='pools',sha256_before_summary=pool_digest.hexdigest()))
        stream.flush()
        os.fsync(stream.fileno())
    with (out/'.tokens.jsonl.pending').open('wb') as stream:
        _write_line(stream,dict(common,file_kind='tokens'),token_digest)
        for row in token_rows:
            _write_line(stream,row,token_digest)
        _write_line(stream,dict(summary,file_kind='tokens',sha256_before_summary=token_digest.hexdigest()))
        stream.flush()
        os.fsync(stream.fileno())
    if finish_pending_snapshot(out, ctx.block_number) is None:
        raise CaptureError('Final snapshot serialization was incomplete; journals retained')
    say(f'Wrote tokens.jsonl ({len(token_rows):,} tokens) and pools.jsonl ({len(output_pools):,} pool rows).')
    say(f'Retained pools with unresolved adapter state: {retained_unresolved:,}. Read the embedded coverage fields.')
    return 2 if args.strict and retained_unresolved else 0


def rpc_transport_self_test():
    """Transient upstream retries keep request IDs and historical state fixed."""
    from unittest.mock import patch
    block_ref = {'blockHash': DEFAULT_BLOCK_HASH, 'requireCanonical': True}
    params = [{'to': WETH, 'data': encode_call('totalSupply()')}, block_ref]

    class Reply:
        def __init__(self, value):
            self.value = value
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self):
            return json.dumps(self.value).encode()

    def transport(replies, operation, retries=2):
        bodies = []
        def open_request(request, **kwargs):
            bodies.append(request.data)
            assert kwargs['context'].verify_mode == ssl.CERT_REQUIRED
            assert kwargs['context'].check_hostname
            assert len(bodies) <= len(replies), 'unexpected extra retry'
            return Reply(replies[len(bodies) - 1])
        client = RPCClient('https://example.invalid', rps=0, retries=retries)
        with patch.object(urllib.request, 'urlopen', open_request), patch.object(time, 'sleep'):
            try:
                outcome = operation(client)
            except RPCError as exc:
                outcome = exc
        assert all(body == bodies[0] for body in bodies)
        request = json.loads(bodies[0])
        for item in request if isinstance(request, list) else [request]:
            assert item['params'][-1] == block_ref
        return client, bodies, outcome

    stale = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32000, 'message': 'layer stale'}}
    success = {'jsonrpc': '2.0', 'id': 1, 'result': '0x01'}
    client, bodies, outcome = transport([stale, success], lambda rpc: rpc.raw('eth_call', params))
    assert outcome == '0x01' and len(bodies) == 2 and not client.abort.is_set()
    assert client.stats['stale_layer_retries'] == 1
    client, bodies, outcome = transport([stale] * 3, lambda rpc: rpc.raw('eth_call', params))
    assert isinstance(outcome, RPCError) and outcome.is_stale_layer and len(bodies) == 3
    assert client.stats['stale_layer_retries'] == 2 and client.stats['stale_layer_failures'] == 1
    assert not client.abort.is_set()
    for code, message, fatal in (
            (3, 'execution reverted: layer stale', False),
            (-32000, 'layer stale: unknown provider error', False),
            (-32000, 'missing trie node', True),
            (403, 'access denied', True)):
        reply = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': code, 'message': message}}
        client, bodies, outcome = transport([reply], lambda rpc: rpc.raw('eth_call', params))
        assert isinstance(outcome, RPCError) and len(bodies) == 1
        assert client.abort.is_set() is fatal and not client.stats['stale_layer_retries']
    second = {'jsonrpc': '2.0', 'id': 2, 'result': '0x02'}
    client, bodies, outcome = transport([[stale, second], [second, success]],
        lambda rpc: rpc.batch([('eth_call', params), ('eth_call', params)]))
    assert outcome == ['0x01', '0x02'] and len(bodies) == 2
    for code, message in ((-32000, 'missing trie node'), (403, 'access denied')):
        fatal = {'jsonrpc': '2.0', 'id': 2, 'error': {'code': code, 'message': message}}
        client, bodies, outcome = transport([[stale, fatal]],
            lambda rpc: rpc.batch([('eth_call', params), ('eth_call', params)]))
        assert isinstance(outcome, RPCError) and len(bodies) == 1 and client.abort.is_set()
        assert not client.stats['stale_layer_retries']


def checkpoint_self_test():
    """Exercise interrupted pages/chunks and reject committed corruption offline."""
    import tempfile
    from types import SimpleNamespace
    address = '0x' + '01' * 20
    pool = {'family': 'v3', 'address': address, 'pool_key': address, 'factory': WETH,
        'tokens': [NATIVE, WETH], 'parameters': {'tick_spacing': 1}, 'authenticated': True}
    pool['pool_id'] = pool_identity(pool)

    def context(directory):
        return SimpleNamespace(block_number=DEFAULT_BLOCK, block_hash=DEFAULT_BLOCK_HASH,
            progress_path=Path(directory) / 'pools.jsonl', tick_progress_path=Path(directory) / 'tokens.jsonl',
            overwrite=False, call_gas=0, history=SimpleNamespace(on_progress=None))

    def mint(number, liquidity, signature=_TICK_HISTORY_SIGNATURES[0]):
        custom = signature == _TICK_HISTORY_SIGNATURES[3]
        data_types = ['address'] + (['uint256'] if custom else []) + ['uint128', 'uint256', 'uint256']
        data_values = [WETH] + ([0] if custom else []) + [liquidity, 0, 0]
        return {'blockNumber': hex(number), 'blockHash': '0x' + 'ab' * 32,
            'transactionHash': '0x' + 'cd' * 32, 'transactionIndex': '0x0', 'logIndex': '0x0',
            'address': address, 'removed': False,
            'topics': ['0x' + keccak256(signature.encode()).hex(),
                       '0x' + abi_encode(['address'], [WETH]).hex(),
                       '0x' + abi_encode(['int24'], [-10]).hex(),
                       '0x' + abi_encode(['int24'], [10]).hex()],
            'data': '0x' + abi_encode(data_types, data_values).hex()}

    with tempfile.TemporaryDirectory(prefix='robinhood-checkpoint-', dir='/tmp') as directory:
        first = context(directory)

        def interrupted_logs(flt, start, end):
            assert start == 0
            yield mint(1, 7)
            first.history.on_progress(2)
            yield mint(2, 3)  # Delivered but not committed: must be replayed once.
            raise InterruptedError('simulated interrupted page')

        first.get_logs = interrupted_logs
        try:
            build_tick_history(first, [dict(pool)])
            raise AssertionError('interrupted history unexpectedly completed')
        except InterruptedError:
            pass
        assert not hasattr(first, '_tick_history')
        with first.tick_progress_path.open('ab') as stream:
            stream.write(b'{"record_type":"tick_delta"')
        second = context(directory)

        def resumed_logs(flt, start, end):
            assert start == 2
            yield mint(2, 3)
            second.history.on_progress(end + 1)

        second.get_logs = resumed_logs
        result = build_tick_history(second, [dict(pool)])
        assert result[(address, ())]['ticks'] == {-10: (10, 10), 10: (10, -10)}
        assert result[(address, ())]['event_count'] == 2
        third = context(directory)
        third.get_logs = lambda *args: (_ for _ in ()).throw(AssertionError('complete history rescanned'))
        assert build_tick_history(third, [dict(pool)])[(address, ())]['ticks'] == result[(address, ())]['ticks']
        changed = context(directory)
        changed.block_hash = '0x' + 'ef' * 32
        try:
            build_tick_history(changed, [dict(pool)])
            raise AssertionError('changed target accepted')
        except CaptureError:
            pass

        changed_pool = dict(pool, parameters={'tick_spacing': 2})
        try:
            build_tick_history(context(directory), [changed_pool])
            raise AssertionError('changed pool set accepted')
        except CaptureError:
            pass
        raw = first.tick_progress_path.read_bytes()
        first.tick_progress_path.write_bytes(raw.replace(b'[-10,7,7]', b'[-10,6,6]', 1))
        try:
            build_tick_history(context(directory), [dict(pool)])
            raise AssertionError('committed history corruption accepted')
        except CaptureError:
            pass
        first.tick_progress_path.write_bytes(raw.replace(b'"ticks":[', b'"ticks":invalid[', 1))
        try:
            build_tick_history(context(directory), [dict(pool)])
            raise AssertionError('malformed newline-terminated history row accepted')
        except CaptureError:
            pass

        # Discovery and state share a file. A discovery restart must preserve
        # the later journal and discard only its uncommitted pool-state tail.
        state_ctx = context(directory)
        stream, _, _ = _open_discovery_progress(state_ctx)
        _write_line(stream, {'record_type': 'candidate', 'pool': pool}, state_ctx._discovery_digest)
        _write_line(stream, {'record_type': 'cursor', 'next_block': DEFAULT_BLOCK + 1,
            'sha256_before_cursor': state_ctx._discovery_digest.hexdigest()}, state_ctx._discovery_digest)
        stream.close()
        assert pool_state_checkpoint(state_ctx, [pool]) == set()
        captured = dict(pool, state={'reserves': [3, 4]}, coverage={'complete': False, 'unresolved': ['probe']})
        pool_state_checkpoint(state_ctx, [pool], write=[captured], done=1)
        with state_ctx.progress_path.open('ab') as stream:
            _write_line(stream, {'record_type': 'pool_capture', 'pool': captured})
            stream.write(b'{"record_type":"state_cursor"')
        restart = context(directory)
        stream, registry, number = _open_discovery_progress(restart)
        stream.close()
        assert number == DEFAULT_BLOCK + 1
        assert pool_state_checkpoint(restart, list(registry.values())) == {pool['pool_id']}
        assert registry[pool['pool_id']]['state']['reserves'] == [3, 4]
        raw = restart.progress_path.read_bytes()
        restart.progress_path.write_bytes(raw.replace(b'"reserves":[3,4]', b'"reserves":[2,4]', 1))
        try:
            pool_state_checkpoint(restart, [pool])
            raise AssertionError('committed pool-state corruption accepted')
        except CaptureError:
            pass
        restart.progress_path.write_bytes(raw.replace(b'"state":', b'"state":invalid', 1))
        try:
            pool_state_checkpoint(restart, [pool])
            raise AssertionError('malformed newline-terminated state row accepted')
        except CaptureError:
            pass
        restart.progress_path.write_bytes(raw.replace(b'"record_type":"candidate"', b'"record_type":invalid', 1))
        try:
            _open_discovery_progress(context(directory))
            raise AssertionError('malformed newline-terminated discovery row accepted')
        except CaptureError:
            pass

        restart.progress_path.unlink()
        pair = dict(pool, family='v2', parameters={}, authenticated=False)
        state_ctx = context(directory)
        stream, _, _ = _open_discovery_progress(state_ctx)
        _write_line(stream, {'record_type': 'candidate', 'pool': pair}, state_ctx._discovery_digest)
        _write_line(stream, {'record_type': 'cursor', 'next_block': DEFAULT_BLOCK + 1,
            'sha256_before_cursor': state_ctx._discovery_digest.hexdigest()}, state_ctx._discovery_digest)
        stream.close()
        assert pool_state_checkpoint(state_ctx, [pair]) == set()
        resolved = dict(pair, family='solidly', parameters={'stable': False},
            state={'stable': False, 'reserves': [3, 4]}, coverage={'complete': False, 'unresolved': ['probe']},
            _authentication_calls={(address, 'stable()', ()): '0x00'})
        pool_state_checkpoint(state_ctx, [pair], write=[resolved], done=1)
        restart = context(directory)
        stream, registry, _ = _open_discovery_progress(restart)
        stream.close()
        assert pool_state_checkpoint(restart, list(registry.values())) == {pair['pool_id']}
        assert registry[pair['pool_id']]['family'] == 'solidly'
        assert '_authentication_calls' not in registry[pair['pool_id']]

        # A crash after the first rename must finish the second without RPC.
        common = dict(record_type='snapshot', capture_id='offline-publication', schema_version=SCHEMA_VERSION,
            chain_id=CHAIN_ID, block_number=DEFAULT_BLOCK, block_hash=DEFAULT_BLOCK_HASH)
        summary = dict(record_type='summary', capture_id=common['capture_id'], write_complete=True,
            pool_rows=0, token_rows=0, selected_pools_with_unresolved_state=0)
        for kind in ('pools', 'tokens'):
            digest = hashlib.sha256()
            with (Path(directory) / ('.' + kind + '.jsonl.pending')).open('wb') as stream:
                _write_line(stream, dict(common, file_kind=kind), digest)
                _write_line(stream, dict(summary, file_kind=kind, sha256_before_summary=digest.hexdigest()))
        os.replace(Path(directory) / '.pools.jsonl.pending', Path(directory) / 'pools.jsonl')
        assert finish_pending_snapshot(directory)['capture_id'] == common['capture_id']
        assert sorted(path.name for path in Path(directory).iterdir()) == ['pools.jsonl', 'tokens.jsonl']


def self_test():
    assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    assert keccak256(b'Transfer(address,address,uint256)').hex() == 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
    assert encode_call('getReserves()') == '0x0902f1ac'
    assert encode_call('0xab54e3b8') == '0xab54e3b8'
    try:
        encode_call('0xab54e3b8', (1,))
    except ValueError:
        pass
    else:
        raise AssertionError('Selector-only calls must reject untyped arguments')
    assert abi_encode(['int24'],[-1]) == b'\xff'*32
    assert abi_encode(['(address,uint24)'],[(WETH,3000)]) == abi_encode(['address','uint24'],[WETH,3000])
    def edge(ident,a,b):
        return {'pool_id':ident,'tokens':[a,b]}
    pools = [edge('ab1','a','b'),edge('ab2','a','b'),edge('bc','b','c'),
             edge('cd','c','d'),edge('de','d','e'),edge('ec','e','c'),edge('ef','e','f')]
    keep,_ = cycle_selection(pools)
    assert keep == {'ab1','ab2','bc','cd','de','ec'}  # preserve the bridge; remove only the tail
    no_merge,_ = cycle_selection([edge('native',NATIVE,'x'),edge('wrapped',WETH,'x')])
    assert no_merge == set()
    with_wrap,_ = cycle_selection([edge('native',NATIVE,'x'),edge('wrapped',WETH,'x'),edge('wrap',NATIVE,WETH)])
    assert with_wrap == {'native','wrapped','wrap'}
    assert normalized({'n':2**255,'tick':-887272,'ok':True}) == {'n':str(2**255),'tick':'-887272','ok':True}
    class OrderedRPC(RPCClient):
        def _post(self,payload):
            requests = payload if isinstance(payload,list) else [payload]
            replies = [{'jsonrpc':'2.0','id':r['id'],'result':r['params'][0]} for r in reversed(requests)]
            return replies if isinstance(payload,list) else replies[0]
    rpc = OrderedRPC('https://example.invalid',batch_size=2,rps=0)
    assert rpc.batch([('test',[i]) for i in range(5)]) == list(range(5))
    assert rpc.batch([]) == []
    class VirtualsFixture:
        block_hash = DEFAULT_BLOCK_HASH
        _virtuals_proof = {'verified': True}
        def calls(self, jobs):
            values = []
            for address, signature, args in jobs:
                if address == _VIRTUALS_SAMPLE:
                    value = {'tokenA()': int('ff' * 20, 16), 'tokenB()': int(WETH, 16),
                             'router()': int(_VIRTUALS_ROUTER, 16), 'getReserves()': (17, 23),
                             'kLast()': 391, **{s: 11 for s in _VIRTUALS_EXTENSION_GETTERS}}[signature]
                elif address == _VIRTUALS_FACTORY:
                    value = {'buyTax()': 1, 'sellTax()': 2, 'taxVault()': int(WETH, 16),
                             'router()': int(_VIRTUALS_ROUTER, 16)}[signature]
                elif address == _VIRTUALS_ROUTER:
                    value = {'factory()': int(_VIRTUALS_FACTORY, 16), 'assetToken()': int(WETH, 16)}[signature]
                else:
                    assert signature == 'balanceOf(address)' and args == (_VIRTUALS_SAMPLE,)
                    value = 17 if address == '0x' + 'ff' * 20 else 23
                words = value if isinstance(value, tuple) else (value,)
                values.append('0x' + b''.join(_word(n) for n in words).hex())
            return values
    virtuals_pool = {'address': _VIRTUALS_SAMPLE, 'factory': _VIRTUALS_FACTORY,
                    'tokens': ['0x' + 'ff' * 20, WETH], '_virtuals_authenticated_at': DEFAULT_BLOCK_HASH}
    virtuals = capture_virtuals(VirtualsFixture(), virtuals_pool)
    assert virtuals_pool['tokens'] == ['0x' + 'ff' * 20, WETH]
    assert virtuals['state']['reserves'] == [17, 23] and virtuals['state']['balances'] == [17, 23]
    assert virtuals['coverage']['complete'] is False and virtuals['coverage']['unresolved']
    assert virtuals['state']['fee']['denominator'] is None
    assert cl_bitmap_bounds(1) == (-3466,3465)
    ramses_claim = {'family': 'v3', 'factory': RAMSES_V3_FACTORY,
                    'tokens': [WETH, '0x5fc5360d0400a0fd4f2af552add042d716f1d168'],
                    'parameters': {'configured_fee': 250, 'tick_spacing': 5}}
    assert cl_membership_job(ramses_claim)[1:] == (
        'getPool(address,address,int24)', (*ramses_claim['tokens'], 5))
    assert cl_factory_profile(ramses_claim)['fee_mutable'] is True
    ramses_mint = RAMSES_V3_PROFILE['liquidity_mint_signature']
    assert _ACTIVITY_TOPICS['0x' + keccak256(ramses_mint.encode()).hex()] == ramses_mint
    rpc_transport_self_test()
    checkpoint_self_test()
    say('Offline self-tests passed; no network calls; temporary restart probes cleaned up.')


def load_dotenv(path=None):
    """Load literal credentials; preserve existing environment and never run shell code."""
    path = Path('.env') if path is None else Path(path)
    if not path.is_file():
        return []
    supported = {'ENVIO_API_TOKEN', 'ALCHEMY_API_KEY', 'ROBINHOOD_RPC_URL'}
    loaded = []
    for number, raw in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)', line)
        if not match:
            raise CaptureError(f'Invalid .env assignment on line {number}')
        key, value = match.groups()
        if key not in supported or key in os.environ:
            continue
        if value[:1] in ('"', "'"):
            quote = value[0]
            end = value.find(quote, 1)
            if end < 0 or (value[end+1:].strip() and not value[end+1:].lstrip().startswith('#')):
                raise CaptureError(f'Invalid quoted .env value on line {number}')
            value = value[1:end]
        else:
            value = re.split(r'\s+#', value, maxsplit=1)[0].rstrip()
        if '\x00' in value:
            raise CaptureError(f'Invalid .env value on line {number}')
        os.environ[key] = value
        loaded.append(key)
    return loaded


def main(argv=None):
    parser = argparse.ArgumentParser(description='Capture Robinhood fixed-block pool state into tokens.jsonl and pools.jsonl.')
    parser.add_argument('--block',type=lambda x:int(x,0),default=DEFAULT_BLOCK,help=f'Fixed block number; default {DEFAULT_BLOCK}')
    parser.add_argument('--out',default='snapshot-v3',help='Output directory; contains exactly the two data files')
    parser.add_argument('--workers',type=int,default=4,help='Concurrent pool/metadata jobs')
    parser.add_argument('--batch-size',type=int,default=50,help='Maximum JSON-RPC batch size')
    parser.add_argument('--rps',type=float,default=12,help='Maximum RPC method calls/second across workers')
    parser.add_argument('--log-span',type=int,default=2_000_000,help='Initial historical log range; automatically shrinks on limits')
    parser.add_argument('--call-gas',type=int,default=0,help='Optional eth_call gas limit; 0 uses provider default')
    parser.add_argument('--timeout',type=int,default=60,help='RPC request timeout in seconds')
    parser.add_argument('--retries',type=int,default=5,help='RPC transient-error retries')
    parser.add_argument('--no-prune',action='store_true',help='Capture all discovered candidates including branches and empty pools')
    parser.add_argument('--keep-pruned',action='store_true',help='Retain excluded rows with selection.keep=false')
    parser.add_argument('--no-wrap',action='store_true',help='Disable the explicit ETH/WETH conversion edge')
    parser.add_argument('--merge-native',action='store_true',help='Alias WETH to ETH in graph_tokens and leaf pruning only; retain settlement token IDs')
    parser.add_argument('--no-multicall',action='store_true',help='Use ordinary RPC batches instead of verified Multicall3 for tick/bin reads')
    parser.add_argument('--strict',action='store_true',help='Exit 2 after export if a retained pool has unresolved adapter state')
    parser.add_argument('--overwrite',action='store_true',help='Replace existing tokens.jsonl/pools.jsonl in the chosen directory')
    parser.add_argument('--self-test',action='store_true',help='Run small offline invariant tests and exit without an RPC')
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    load_dotenv()
    if args.block < 0 or args.workers < 1 or args.batch_size < 1 or args.log_span < 1 or args.timeout < 1 or args.retries < 0 or args.rps < 0 or args.call_gas < 0:
        parser.error('Invalid negative/zero capture setting')
    token = os.environ.get('ENVIO_API_TOKEN')
    if not token:
        parser.error('Set ENVIO_API_TOKEN in .env')
    url = os.environ.get('ROBINHOOD_RPC_URL') or ('https://robinhood-mainnet.g.alchemy.com/v2/'+os.environ['ALCHEMY_API_KEY'] if os.environ.get('ALCHEMY_API_KEY') else None)
    if not url:
        parser.error('Set ROBINHOOD_RPC_URL to your Alchemy Robinhood mainnet archive RPC URL')
    out = Path(args.out)
    out.mkdir(parents=True,exist_ok=True)
    if not args.overwrite:
        recovered = finish_pending_snapshot(out, args.block)
        if recovered is not None:
            say('Recovered both checksummed final JSONLs after interrupted publication.')
            return 2 if args.strict and recovered.get('selected_pools_with_unresolved_state') else 0
    if not args.overwrite and any((out/name).exists() for name in ('tokens.jsonl','pools.jsonl')):
        resumable = False
        if (out/'pools.jsonl').exists():
            try:
                with (out/'pools.jsonl').open() as stream:
                    progress = json.loads(stream.readline())
                resumable = (progress.get('record_type') == 'capture_progress'
                             and progress.get('stage') == 'discovery'
                             and progress.get('chain_id') == CHAIN_ID
                             and progress.get('block_number') == args.block)
                if resumable and (out/'tokens.jsonl').exists():
                    with (out/'tokens.jsonl').open() as stream:
                        history_progress = json.loads(stream.readline())
                    resumable = (history_progress.get('record_type') == 'capture_progress'
                        and history_progress.get('stage') == 'liquidity_history'
                        and history_progress.get('chain_id') == CHAIN_ID
                        and history_progress.get('block_number') == args.block)
            except (OSError, ValueError):
                pass
        if not resumable:
            parser.error('Output already exists; choose another --out or explicitly use --overwrite')
    rpc = RPCClient(url,batch_size=args.batch_size,timeout=args.timeout,retries=args.retries,rps=args.rps)
    try:
        chain = int(rpc.raw('eth_chainId',[]),16)
        if chain != CHAIN_ID:
            raise CaptureError(f'Wrong chain ID: expected {CHAIN_ID}, received {chain}')
        header = rpc.raw('eth_getBlockByNumber',[hex(args.block),True])
        if not header or int(header['number'],16) != args.block:
            raise CaptureError('Target block was not returned')
        if args.block == DEFAULT_BLOCK and header['hash'].lower() != DEFAULT_BLOCK_HASH:
            raise CaptureError('Default block hash differs from the previously fixed target')
        ctx = CaptureContext(rpc,header,log_span=args.log_span,call_gas=args.call_gas,use_multicall=not args.no_multicall)
        ctx.progress_path = out/'pools.jsonl'
        ctx.tick_progress_path = out/'tokens.jsonl'
        ctx.overwrite = args.overwrite
        ctx.started_at = time.monotonic()
        ctx.history = HyperSync(token, block_number=ctx.block_number, block_hash=ctx.block_hash)
        # Fail early if this endpoint cannot read the exact historical block by
        # hash. Never silently retry at latest or change the target block.
        ctx.raw('eth_getBalance',[NATIVE,ctx.block_ref])
        ctx.code(WETH)
        _single_word(ctx.call(WETH,'totalSupply()'))
        say(f'Pinned chain {CHAIN_ID}, block {args.block:,}, hash {ctx.block_hash}')
        receipts = fetch_receipts(rpc,header)
        return export_snapshot(ctx,header,receipts,args)
    except KeyboardInterrupt:
        rpc.abort.set()
        say('Interrupted. Files without matching final summary records are incomplete.')
        return 130
    except Exception as exc:
        rpc.abort.set()
        say('Capture failed: '+rpc.redact(exc))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
