"""Additional discovery, never an assertion about deployed swap semantics.

Creation events are scanned globally. Curve uses the three documented Robinhood
registries at the capture block because its StableSwap deployment event omits the
pool address. Unknown factories, eventless venues and executable swap state remain
coverage gaps. No current API balances or prices enter a historical capture.
"""

from Crypto.Hash import keccak

ZERO = '0x' + '00' * 20
CURVE_NATIVE = '0x' + 'ee' * 20
LLAMA = 'https://github.com/DefiLlama/dimension-adapters/blob/2ceb4009288d560956690f9cb93bd569c3eef62f/'
SOURCES = (
    LLAMA + 'dexs/curve/index.ts', LLAMA + 'dexs/metric-v1/index.ts',
    LLAMA + 'dexs/orvex.ts', LLAMA + 'dexs/puzzle-ranges/index.ts',
    'https://sourcify.dev/server/v2/contract/4663/0x6fdf38f92ead1adfc04b73aaa947ab254f6c0916?fields=abi',
    'https://sourcify.dev/server/v2/contract/4663/0xd01c774d4a66408326bc65728ac5ae5aaf004032?fields=abi',
    'https://github.com/curvefi/curve-js/tree/fdf70ea6af581790699a797e522360d27400c105/src/constants/abis',
    'https://github.com/curvefi/curve-js/blob/fdf70ea6af581790699a797e522360d27400c105/src/constants/network_constants.ts',
    'https://github.com/balancer/balancer-v3-monorepo/blob/2b9ce4b1b8ad49eafcad8d136f0872ea7c7d5d53/pkg/interfaces/contracts/vault/IVaultEvents.sol',
)
CURVE_FACTORIES = (
    ('0x8271e06e5887fe5ba05234f5315c19f3ec90e8ad', 'curve_stable_ng', None),
    ('0xe7fbd704b938cb8fe26313c3464d4b7b7348c88c', 'curve_twocrypto', 2),
    ('0x6e28493348446503db04a49621d8e6c9a40015fb', 'curve_tricrypto', 3),
)
PAIR = 'PairCreated(address,address,address,uint256)'
SOLIDLY = 'PairCreated(address,address,bool,address,uint256)'
INFINITY = 'Initialize(bytes32,address,address,address,uint24,bytes32,uint160,int24)'
METRIC = ('PoolCreated(address,address,address,uint256,address,address,address,address[],(uint256,uint256,'
          'uint256,uint256,uint256,uint256),uint256,uint256,uint256,uint256,uint24,uint24,uint24,uint24,'
          'address,int24,uint256[],uint256[])')
BALANCER = ('PoolRegistered(address,address,(address,uint8,address,bool)[],uint256,uint32,(address,address,address),'
            '(bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,address),(bool,bool,bool,bool))')
EXTRA_TOPICS = {s: '0x' + keccak.new(digest_bits=256, data=s.encode()).hexdigest()
                for s in (PAIR, SOLIDLY, INFINITY, METRIC, BALANCER)}


def _words(raw):
    if not isinstance(raw, str) or not raw.startswith('0x'):
        raise ValueError('Expected ABI hex data')
    data = bytes.fromhex(raw[2:])
    if len(data) % 32:
        raise ValueError('Incomplete ABI word')
    return [int.from_bytes(data[i:i+32], 'big') for i in range(0, len(data), 32)]


def _uint(value, bits=256):
    if not 0 <= value < 1 << bits:
        raise ValueError('Noncanonical ABI unsigned integer')
    return value


def _int24(value):
    number = value if value < 1 << 255 else value - (1 << 256)
    if not -(1 << 23) <= number < 1 << 23:
        raise ValueError('Noncanonical ABI int24')
    return number


def _address(value):
    return '0x' + format(_uint(value, 160), '040x')


def _boolean(value):
    if value not in (0, 1):
        raise ValueError('Noncanonical ABI boolean')
    return bool(value)


def _arrays(words, head, specs):
    """Decode canonical tails of arrays whose elements occupy a fixed stride."""
    cursor, arrays = head, []
    for index, stride in specs:
        if len(words) <= cursor or words[index] != cursor * 32:
            raise ValueError('Invalid dynamic-array offset')
        count = words[cursor]
        end = cursor + 1 + count * stride
        if end > len(words):
            raise ValueError('Truncated dynamic array')
        arrays.append([words[i:i+stride] for i in range(cursor+1, end, stride)])
        cursor = end
    if cursor != len(words):
        raise ValueError('Trailing ABI data')
    return arrays


def _pool(family, address, tokens, factory, parameters, log=None, key=None):
    if address == ZERO or len(tokens) != len(set(tokens)) or len(tokens) < 2:
        raise ValueError('Invalid pool or duplicate/missing token identities')
    return dict(family=family, address=address, pool_key=key or address, factory=factory,
                tokens=tokens, parameters=parameters, creation=log,
                discovery=dict(method='global_creation_topic_scan' if log else 'fixed_block_factory_registry',
                               implementation_validated=False, pool_identity_validated=False))


def decode_extra(log):
    """Decode exact event shapes, including indexed variants of existing topics.

    A topic match supplies topology evidence only. Callers must still authenticate
    identity and implementation before claiming local quote support.
    """
    topics = log.get('topics', [])
    signature = next((s for s, t in EXTRA_TOPICS.items() if topics and t == topics[0].lower()), None)
    if signature is None:
        raise ValueError('Unrecognized supplemental creation event')
    indexed = [_words(t) for t in topics[1:]]
    if any(len(w) != 1 for w in indexed):
        raise ValueError('Malformed event topic')
    indexed = [w[0] for w in indexed]
    words = _words(log['data'])
    emitter = log['address'].lower()
    if _address(int(emitter, 16)) != emitter:
        raise ValueError('Malformed log emitter')
    parameters = {}
    if signature in (PAIR, SOLIDLY):
        if len(indexed) not in (2, 3):
            raise ValueError('Unexpected indexed pair arguments')
        fields = indexed + words
        if len(fields) != (5 if signature == SOLIDLY else 4):
            raise ValueError('Unexpected pair data length')
        tokens = [_address(v) for v in fields[:2]]
        if signature == SOLIDLY:
            parameters['stable'] = _boolean(fields[2])
        address = _address(fields[-2])
        if ZERO in tokens:
            raise ValueError('Contract pair has zero token')
        pool = _pool('solidly' if signature == SOLIDLY else 'v2', address, tokens, emitter, parameters, log)
    elif signature == INFINITY:
        if len(indexed) != 3 or len(words) != 5:
            raise ValueError('Unexpected Infinity Initialize layout')
        parameters = dict(hooks=_address(words[0]), configured_fee=_uint(words[1], 24),
                          packed_parameters='0x' + format(words[2], '064x'),
                          initial_sqrt_price_x96=_uint(words[3], 160), initial_tick=_int24(words[4]))
        pool = _pool('infinity_cl', emitter, [_address(v) for v in indexed[1:]], None,
                     parameters, log, '0x' + format(indexed[0], '064x'))
    elif signature == METRIC:
        if len(indexed) != 3 or len(words) < 23:
            raise ValueError('Unexpected Metric PoolCreated layout')
        extensions, positive, negative = _arrays(words, 23, ((4, 1), (21, 1), (22, 1)))
        if _address(words[1]) != emitter:
            raise ValueError('Metric event factory differs from emitter')
        parameters = dict(pool_index=words[0], admin=_address(words[2]), price_provider=_address(words[3]),
                          extensions=[_address(v[0]) for v in extensions], extension_orders=words[5:11],
                          price_provider_timelock=words[11], initial_scaled_amounts=words[12:14],
                          minimal_operational_liquidity=words[14],
                          initial_fee_parameters=[_uint(v, 24) for v in words[15:19]],
                          admin_fee_destination=_address(words[19]), initial_bin_distance_e6=_int24(words[20]),
                          initial_nonnegative_bins=[v[0] for v in positive], initial_negative_bins=[v[0] for v in negative])
        pool = _pool('metric', _address(indexed[0]), [_address(v) for v in indexed[1:]], emitter, parameters, log)
    else:
        if len(indexed) != 2 or len(words) < 21:
            raise ValueError('Unexpected Balancer PoolRegistered layout')
        config, = _arrays(words, 21, ((0, 4),))
        token_config = [dict(token=_address(t), token_type=_uint(kind, 8), rate_provider=_address(rate),
                             pays_yield_fees=_boolean(fee)) for t, kind, rate, fee in config]
        parameters = dict(vault=emitter, token_config=token_config, initial_swap_fee_percentage=words[1],
                          pause_window_end_time=_uint(words[2], 32), role_accounts=[_address(v) for v in words[3:6]],
                          initial_hook_flags=[_boolean(v) for v in words[6:16]], hooks=_address(words[16]),
                          liquidity_management=[_boolean(v) for v in words[17:21]])
        pool = _pool('balancer_v3', _address(indexed[0]), [v['token'] for v in token_config],
                     _address(indexed[1]), parameters, log)
    pool['discovery'].update(event_signature=signature, emitter=emitter)
    return pool


def discover_curve(ctx):
    """Enumerate documented registries, including empty pools, at ctx.block_ref.

    Registry/code/count errors propagate: omitting a failed factory would produce
    a misleading successful capture. Individual reverted coin getters preserve
    unresolved rows. Counts and calls are batched without truncating the registry.
    """
    for factory, family, width in CURVE_FACTORIES:
        if ctx.code(factory) == '0x':
            continue  # Registry had not been deployed at the selected block.
        count_words = _words(ctx.call(factory, 'pool_count()'))
        if len(count_words) != 1:
            raise ValueError('Malformed Curve pool_count')
        count = count_words[0]
        seen = set()
        for start in range(0, count, 256):
            indices = range(start, min(start + 256, count))
            addresses = []
            for raw in ctx.calls([(factory, 'pool_list(uint256)', (i,)) for i in indices]):
                words = _words(raw)
                if len(words) != 1 or words[0] == 0:
                    raise ValueError('Malformed Curve registry pool address')
                address = _address(words[0])
                if address in seen:
                    raise ValueError('Duplicate Curve registry pool address')
                seen.add(address)
                addresses.append(address)
            coins = ctx.calls([(factory, 'get_coins(address)', (a,)) for a in addresses], allow_failure=True)
            for index, address, raw in zip(indices, addresses, coins):
                parameters = dict(registry_index=index, registry_pool_count=count)
                try:
                    words = _words(raw)
                    if width is None:
                        arrays, = _arrays(words, 1, ((0, 1),))
                        words = [v[0] for v in arrays]
                    elif len(words) != width:
                        raise ValueError('Wrong Curve coin-array length')
                    tokens = [_address(v) for v in words]
                    if ZERO in tokens:
                        raise ValueError('Curve registry contains zero coin')
                    parameters['registry_coins'] = tokens
                    tokens = [ZERO if t == CURVE_NATIVE else t for t in tokens]
                    pool = _pool(family, address, tokens, factory, parameters)
                except (ValueError, TypeError) as exc:
                    pool = dict(family=family, address=address, pool_key=address, factory=factory,
                                tokens=[], parameters=parameters, creation=None, discovery_error=str(exc),
                                discovery=dict(method='fixed_block_factory_registry', implementation_validated=False))
                pool['discovery'].update(registry=factory, pool_identity_validated=True,
                                         evidence_block_hash=ctx.block_hash, source=SOURCES[0],
                                         underlying_metapool_routes_complete=False)
                yield pool


def capture_state(ctx, pool):
    """Useful pinned getter state; these models still require audited simulators.

    Optional reverts remain null in raw_getters. Fee values are raw protocol units,
    and registration-time parameters are never substituted for current getters.
    """
    family, address, tokens = pool['family'], pool['address'], pool['tokens']
    state = dict(model=family, local_simulation_supported=False)
    missing = ['unverified_deployed_pricing_rounding_and_dynamic_dependencies']
    jobs = []
    if family.startswith('curve_'):
        getters = ['A()', 'fee()', 'admin_fee()', 'get_virtual_price()', 'stored_rates()',
                   'initial_A()', 'future_A()', 'initial_A_time()', 'future_A_time()',
                   'gamma()', 'mid_fee()', 'out_fee()', 'fee_gamma()', 'price_scale()']
        jobs = [(address, s, ()) for s in getters]
        jobs += [(address, 'balances(uint256)', (i,)) for i in range(len(tokens))]
        missing += ['curve_rates_amplification_ramps_and_metapool_execution_not_fully_modelled']
    elif family == 'infinity_cl':
        jobs = [(address, s, (pool['pool_key'],)) for s in ('getSlot0(bytes32)', 'getLiquidity(bytes32)')]
        missing += ['initialized_ticks_not_enumerated', 'infinity_hooks_and_vault_execution_not_modelled']
    elif family == 'balancer_v3':
        vault = pool['parameters']['vault']
        jobs = [(vault, s, (address,)) for s in ('getPoolTokenInfo(address)', 'getPoolTokenRates(address)',
                                               'getPoolConfig(address)', 'getHooksConfig(address)')]
        missing += ['balancer_pool_math_hooks_rate_providers_and_rounding_not_modelled']
    elif family == 'metric':
        jobs = [(token, 'balanceOf(address)', (address,)) for token in tokens]
        missing += ['metric_current_oracle_bins_extensions_and_fees_not_captured']
    else:
        raise ValueError('No supplemental state adapter for ' + family)
    values = ctx.calls(jobs, allow_failure=True)
    state['raw_getters'] = [dict(address=a, signature=s, args=list(args), result=raw)
                            for (a, s, args), raw in zip(jobs, values)]
    def scalar(raw):
        words = _words(raw)
        if len(words) != 1:
            raise ValueError('Expected scalar getter result')
        return words[0]
    try:
        if family.startswith('curve_'):
            state['reserves'] = [scalar(raw) for raw in values[len(getters):]]
            if values[1] is not None:
                state.update(fee=scalar(values[1]), fee_denominator=10**10)
        elif family == 'infinity_cl':
            words = _words(values[0])
            if len(words) != 4:
                raise ValueError('Malformed Infinity slot0')
            state.update(sqrt_price_x96=_uint(words[0], 160), tick=_int24(words[1]),
                         protocol_fee_packed=_uint(words[2], 24), lp_fee_pips=_uint(words[3], 24),
                         fee_denominator=10**6, liquidity=scalar(values[1]), hooks=pool['parameters']['hooks'])
        elif family == 'metric':
            state['balances'] = [scalar(raw) for raw in values]
        else:
            assets, info, balances, last_live = _arrays(_words(values[0]), 4, ((0, 1), (1, 3), (2, 1), (3, 1)))
            if [_address(v[0]) for v in assets] != tokens or any(len(v) != len(tokens) for v in (info, balances, last_live)):
                raise ValueError('Balancer vault token order/count differs from registration')
            state['reserves'] = [v[0] for v in balances]
            words = _words(values[2])
            if len(words) != 13:
                raise ValueError('Malformed Balancer pool config')
            state.update(fee=words[4], fee_denominator=10**18)
    except (ValueError, TypeError) as exc:
        missing.append('partial_getter_decode: ' + str(exc))
    return dict(state=state, coverage=dict(complete=False, scope='local_swap_quote', unresolved=missing),
                dependencies=[], activity_dependencies=list(dict.fromkeys(a for a, _, _ in jobs)))
