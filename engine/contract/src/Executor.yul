// Flash-funded dynamic band cycle executor: compact interpreter over a program, one op per DEX family.
// Entry: an authorized EOA (one of 9 words after the code = OWNER + 8 trader senders; first must be OWNER) sends the
// program as raw calldata. Gains leave to OWNER only (SELL, SWEEP); no venue address is written here.
// Callbacks: the pool we just called runs its armed sub-program (verified by transient caller + keccak hash), or for
// SELL pays the exact gain directly with zero callback calldata.
// Dynamic register (transient slot 3): exact-in hops record their live output in tstore(3); ops with encoded amount 0
// consume tload(3) so band trades succeed and compound even when intermediate hops move between planning and execution.
// Ops (fields packed, big-endian; a zero `to` means this contract):
//  04 PAY     token20 to20 amount16 (0 = tload(3))
//  05 V3      pool20 flags1 to20 amount16 (0 = tload(3)) cbLen2 cb (flags: 1 zf, 2 GridEx, 4 outer lender -> ow)
//  06 V2      pair20 out0_16 out1_16 to20       07 V4LOCK  cbLen2 cb
//  08 V4SWAP  c0_20 c1_20 fee3 ts3 hooks20 zf1 amount16 (0 = tload(3))
//  09 V4TAKE  c20 to20 amount16 (0 = tload(3); bit127 = net take tload(3) - low127, fails LOSS if <=)
//  0a V4PAY   c20 amount16 (0 = sync; bit126 = settle tload(3) from balance; bit127+0 = settle all since sync -> tstore(3);
//             bit127+cap = settle since sync, take surplus above cap)
//  0b SNAP    token20                           0c CHECK token20 min16
//  0d GUARD   target20 hash8 len2 data          0e WRAP amount16 (0 = tload(3))
//  0f UNWRAP  amount16 (0 = tload(3))           10 V2FLASH pair20 out0_16 out1_16 cbLen2 cb
//  11 CURVE   pool20 kind1 i1 j1 token20 amount16
//  12 LB      pair20 swapForY1 to20             13 DODO    pool20 sellBase1 to20
//  14 WOOFI   pool20 from20 to20 amount16 (0 = tload(3)) rcpt20
//  15 MAV     pool20 tokenAIn1 amount16 to20 tickLimit4
//  16 VIRTU   pair20 out16 tokenOut20 to20       17 WELL    well20 from20 to20 amount16 rcpt20
//  18 BALV2   vault20 poolId32 in20 out20 amount16 rcpt20  19 FLUID  pool20 in20 dir1 amount16 rcpt20
//  1a PSM3    psm20 in20 out20 amount16 rcpt20  1b WOMBAT  pool20 from20 to20 amount16 rcpt20
//  1c DODO1   pool20 token20 sell1 amount16 out16
//  1e ELASTIC pool20 isToken0 1 to20 amount16 cbLen2 cb    1f IZI    pool20 x2y1 to20 amount16 bound3 cbLen2 cb
//  20 METRIC  pool20 flags1 to20 amount16 (0 = tload(3)) cbLen2 cb (flags: 1 zf, 2 outer lender -> ow)
//  21 REVEAL  out20 in20                        22 DEADLINE ts8 l1_8
//  23 SWEEP   token20 min16                     24 SHARK   pool20 zf1 to20 amount16 limit20 cbLen2 cb
//  25 DFX     pool20 in20 out20 amount16        26 LOCK    kind1 vault20 cbLen2 cb
//  27 BALV3   pool20 in20 out20 amount16 (0 = tload(3)) rcpt20
//  28 EKUBO   t0_20 t1_20 config32 zf1 amount16 (0 = tload(3)) rcpt20
//  29 PCS     mgr20 c0_20 c1_20 fee3 params5 flags1 amount16 (0 = tload(3)) rcpt20 [hook20]
//  2a V2B     pair20 out0_16 out1_16 to20       2b V3V     pool20 flags1 to20 amount16 (0 = tload(3)) value16 cbLen2 cb
//  2c VALUE   value16                           2d SELL    pool20 zf1 token20 min16
//  2e RCHECK  min16 (LOSS unless tload(3) >= min)
object "Executor" {
    code {
        let size := datasize("runtime")
        datacopy(0, dataoffset("runtime"), size)
        codecopy(size, sub(codesize(), 288), 288)
        // refuse deploy unless 9 caller words (288 bytes) were appended starting with OWNER
        if iszero(eq(mload(size), caller())) { revert(0, 0) }
        return(0, add(size, 288))
    }
    object "runtime" {
        code {
            if iszero(calldatasize()) { stop() }
            let armed := tload(1)
            if and(eq(caller(), and(armed, 0xffffffffffffffffffffffffffffffffffffffff)), tload(0)) { callback(armed) }
            if or(tload(0), iszero(auth(caller()))) { fail(0x41555448) }
            tstore(0, 1)
            calldatacopy(P(), 0, calldatasize())
            mstore(0x40, add(P(), add(calldatasize(), 0x20)))
            run(P(), add(P(), calldatasize()))
            tstore(0, 0)
            stop()

            function P() -> p { p := 0x200 }
            function B() -> b { b := 0x80 }
            function S() -> s { s := mload(0x40) }
            function WETH() -> a { a := 0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73 }
            function PM() -> a { a := 0x8366a39cc670b4001a1121b8f6a443a643e40951 }
            function OWNER() -> a {
                codecopy(0, sub(codesize(), 288), 32)
                a := mload(0)
            }
            function a20(p) -> a { a := shr(96, mload(p)) }
            function u16(p) -> v { v := shr(240, mload(p)) }
            function u128(p) -> v { v := shr(128, mload(p)) }
            function me(a) -> b { b := a if iszero(a) { b := address() } }
            // transient slot of a token SNAP (clear of slots 0..3)
            function snap(t) -> k { k := or(t, shl(160, 1)) }

            function auth(c) -> ok {
                codecopy(0, sub(codesize(), 288), 288)
                ok := or(
                    or(
                        or(eq(c, mload(0)), eq(c, mload(0x20))),
                        or(eq(c, mload(0x40)), eq(c, mload(0x60)))
                    ),
                    or(
                        or(eq(c, mload(0x80)), eq(c, mload(0xa0))),
                        or(
                            or(eq(c, mload(0xc0)), eq(c, mload(0xe0))),
                            eq(c, mload(0x100))
                        )
                    )
                )
            }

            function callback(e) {
                tstore(1, 0)
                let mode := and(shr(160, e), 0xff)
                // fast SELL callback: 0-byte callback calldata, pay exact armed token (slot 2) & gain (slot 3) to pool
                if eq(mode, 0xff) {
                    pay(tload(2), caller(), tload(3))
                    stop()
                }
                // outer lender callback: capture live -deltaOut into dynamic register (slot 3)
                let ow := and(shr(176, e), 3)
                if ow {
                    let outAmt := sub(0, calldataload(add(4, shl(5, sub(ow, 1)))))
                    if slt(outAmt, 1) { fail(0x50415254) }
                    tstore(3, outAmt)
                }
                let off := add(4, shl(5, sub(mode, 0x80)))
                let len := sub(calldatasize(), off)
                if lt(mode, 0x80) {
                    off := add(4, calldataload(add(4, shl(5, mode))))
                    len := calldataload(off)
                    off := add(off, 0x20)
                }
                calldatacopy(P(), off, len)
                if iszero(eq(keccak256(P(), len), tload(2))) { fail(0x48415348) }
                mstore(0x40, add(P(), add(len, 0x20)))
                run(P(), add(P(), len))
                switch and(shr(168, e), 0xff)
                case 1 {
                    mstore(0, 0x20)
                    mstore(0x20, 0)
                    return(0, 0x40)
                }
                case 2 {
                    mstore(0, 0x439148f0bbc682ca079e46d6e2c2f0c1e3b820f1a291b069d8882abf8cf18dd9)
                    return(0, 0x20)
                }
                default { stop() }
            }

            function run(p, end) {
                for { } lt(p, end) { } {
                    let op := byte(0, mload(p))
                    p := add(p, 1)
                    switch op
                    // hot band-executor dispatch order
                    case 0x05 { p := v3(p) }
                    case 0x20 { p := metric(p) }
                    case 0x04 {
                        let amt := u128(add(p, 40))
                        if iszero(amt) { amt := tload(3) if iszero(amt) { fail(0x50415254) } }
                        pay(a20(p), a20(add(p, 20)), amt)
                        p := add(p, 56)
                    }
                    case 0x22 {
                        let t := shr(192, mload(p))
                        if or(or(lt(timestamp(), t), gt(timestamp(), add(t, 1))), gt(number(), add(shr(192, mload(add(p, 8))), 1))) { exit(p) }
                        p := add(p, 16)
                    }
                    case 0x07 { p := v4lock(p) }
                    case 0x08 { p := v4swap(p) }
                    case 0x09 { p := v4take(p) }
                    case 0x0a { p := v4pay(p) }
                    case 0x23 {
                        let t := a20(p)
                        let b := bal(t)
                        if lt(b, add(tload(snap(t)), u128(add(p, 20)))) { fail(0x4c4f5353) }
                        pay(t, OWNER(), b)
                        p := add(p, 36)
                    }
                    case 0x2d { p := sell(p) }
                    case 0x2e {
                        if lt(tload(3), u128(p)) { fail(0x4c4f5353) }
                        p := add(p, 16)
                    }
                    case 0x0c {
                        let t := a20(p)
                        if lt(bal(t), add(tload(snap(t)), u128(add(p, 20)))) { fail(0x4c4f5353) }
                        p := add(p, 36)
                    }
                    case 0x0f {
                        let amt := u128(p)
                        if iszero(amt) { amt := tload(3) if iszero(amt) { fail(0x50415254) } }
                        ext(WETH(), 0, 0x2e1a7d4d, amt, 0, 0, 0x24)
                        p := add(p, 16)
                    }
                    case 0x0e {
                        let amt := u128(p)
                        if iszero(amt) { amt := tload(3) if iszero(amt) { fail(0x50415254) } }
                        ext(WETH(), amt, 0xd0e30db0, 0, 0, 0, 4)
                        p := add(p, 16)
                    }
                    case 0x14 { p := woofi(p) }
                    case 0x0b {
                        let t := a20(p)
                        tstore(snap(t), bal(t))
                        p := add(p, 20)
                    }
                    case 0x0d { p := guard(p) }
                    case 0x06 { p := v2(p) }
                    case 0x2a { p := v2b(p) }
                    case 0x2b { p := v3v(p) }
                    case 0x2c {
                        if lt(callvalue(), u128(p)) { fail(0x56414c55) }
                        p := add(p, 16)
                    }
                    case 0x10 { p := v2flash(p) }
                    case 0x18 { p := balv2(p) }
                    case 0x19 { p := fluid(p) }
                    case 0x13 { p := dodo(p) }
                    case 0x12 { p := lb(p) }
                    case 0x11 { p := curve(p) }
                    case 0x15 { p := mav(p) }
                    case 0x16 { p := virtu(p) }
                    case 0x17 { p := well(p) }
                    case 0x1a { p := psm3(p) }
                    case 0x1b { p := wombat(p) }
                    case 0x1c { p := dodo1(p) }
                    case 0x1e { p := elastic(p) }
                    case 0x1f { p := izi(p) }
                    case 0x24 { p := shark(p) }
                    case 0x25 { p := dfx(p) }
                    case 0x26 { p := lock(p) }
                    case 0x27 { p := balv3(p) }
                    case 0x28 { p := ekubo(p) }
                    case 0x29 { p := pcs(p) }
                    case 0x21 {
                        let t := a20(p)
                        let v := sub(bal(t), tload(snap(t)))
                        let left := bal(a20(add(p, 20)))
                        mstore(0, shl(224, 0x5245564c))
                        mstore(4, v)
                        mstore(0x24, left)
                        revert(0, 0x44)
                    }
                    default { fail(0x4f50) }
                }
            }

            function arm(t, mode, ret, ow, cb, len) {
                tstore(2, keccak256(cb, len))
                tstore(1, or(t, or(shl(160, mode), or(shl(168, ret), shl(176, ow)))))
            }

            function v3(p) -> q {
                let pool := a20(p)
                let f := byte(0, mload(add(p, 20)))
                let z := and(f, 1)
                let amt := u128(add(p, 41))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let len := u16(add(p, 57))
                let cb := add(p, 59)
                let m := S()
                mstore(m, shl(224, 0x128acb08))
                mstore(add(m, 4), me(a20(add(p, 21))))
                mstore(add(m, 0x24), z)
                mstore(add(m, 0x44), amt)
                let l := limit(z)
                if and(f, 2) {
                    l := 1461300573427867316570072651998408279850435624080
                    if z { l := 989315 }
                }
                mstore(add(m, 0x64), l)
                mstore(add(m, 0x84), 0xa0)
                mstore(add(m, 0xa4), len)
                mcopy(add(m, 0xc4), cb, len)
                arm(pool, 2, 0, mul(iszero(iszero(and(f, 4))), add(1, z)), cb, len)
                if iszero(call(gas(), pool, 0, m, add(0xc4, len), 0, 0x40)) { bubble() }
                tstore(1, 0)
                used_out(iszero(z), amt)
                q := add(cb, len)
            }

            // band check + whole-gain sale through V3-type pool `pool` to OWNER, using 0-byte fast callback
            function sell(p) -> q {
                let pool := a20(p)
                let z := byte(0, mload(add(p, 20)))
                let t := a20(add(p, 21))
                let s := tload(snap(t))
                let b := bal(t)
                if lt(b, add(s, u128(add(p, 41)))) { fail(0x4c4f5353) }
                let g := sub(b, s)
                let m := B()
                mstore(m, shl(224, 0x128acb08))
                mstore(add(m, 4), OWNER())
                mstore(add(m, 0x24), z)
                mstore(add(m, 0x44), g)
                mstore(add(m, 0x64), limit(z))
                mstore(add(m, 0x84), 0xa0)
                mstore(add(m, 0xa4), 0)
                tstore(2, t)
                tstore(3, g)
                tstore(1, or(pool, shl(160, 0xff)))
                if iszero(call(gas(), pool, 0, m, 0xc4, 0, 0x40)) { bubble() }
                tstore(1, 0)
                if or(lt(returndatasize(), 0x40), iszero(eq(mload(shl(5, iszero(z))), g))) { fail(0x50415254) }
                q := add(p, 57)
            }

            function v2(p) -> q {
                let m := B()
                mstore(m, shl(224, 0x022c0d9f))
                mstore(add(m, 4), u128(add(p, 20)))
                mstore(add(m, 0x24), u128(add(p, 36)))
                mstore(add(m, 0x44), me(a20(add(p, 52))))
                mstore(add(m, 0x64), 0x80)
                mstore(add(m, 0x84), 0)
                if iszero(call(gas(), a20(p), 0, m, 0xa4, 0, 0)) { bubble() }
                q := add(p, 72)
            }

            // flat-fee V3 pool: V3 with ETH fee as call value (value16 after amount16)
            function v3v(p) -> q {
                let pool := a20(p)
                let f := byte(0, mload(add(p, 20)))
                let z := and(f, 1)
                let amt := u128(add(p, 41))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let len := u16(add(p, 73))
                let cb := add(p, 75)
                let m := S()
                mstore(m, shl(224, 0x128acb08))
                mstore(add(m, 4), me(a20(add(p, 21))))
                mstore(add(m, 0x24), z)
                mstore(add(m, 0x44), amt)
                mstore(add(m, 0x64), limit(z))
                mstore(add(m, 0x84), 0xa0)
                mstore(add(m, 0xa4), len)
                mcopy(add(m, 0xc4), cb, len)
                arm(pool, 2, 0, mul(iszero(iszero(and(f, 4))), add(1, z)), cb, len)
                if iszero(call(gas(), pool, u128(add(p, 57)), m, add(0xc4, len), 0, 0x40)) { bubble() }
                tstore(1, 0)
                used_out(iszero(z), amt)
                q := add(cb, len)
            }

            // BrownFi pair: swap(amount0Out, amount1Out, to), no callback
            function v2b(p) -> q {
                let m := B()
                mstore(m, shl(224, 0x6d9a640a))
                mstore(add(m, 4), u128(add(p, 20)))
                mstore(add(m, 0x24), u128(add(p, 36)))
                mstore(add(m, 0x44), me(a20(add(p, 52))))
                if iszero(call(gas(), a20(p), 0, m, 0x64, 0, 0)) { bubble() }
                q := add(p, 72)
            }

            function v4lock(p) -> q {
                let len := u16(p)
                let cb := add(p, 2)
                let m := S()
                mstore(m, shl(224, 0x48c89491))
                mstore(add(m, 4), 0x20)
                mstore(add(m, 0x24), len)
                mcopy(add(m, 0x44), cb, len)
                arm(PM(), 0, 1, 0, cb, len)
                if iszero(call(gas(), PM(), 0, m, add(0x44, len), 0, 0)) { bubble() }
                tstore(1, 0)
                q := add(cb, len)
            }

            function v4swap(p) -> q {
                let m := B()
                let z := byte(0, mload(add(p, 66)))
                let amt := u128(add(p, 67))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                mstore(m, shl(224, 0xf3cd914c))
                mstore(add(m, 4), a20(p))
                mstore(add(m, 0x24), a20(add(p, 20)))
                mstore(add(m, 0x44), shr(232, mload(add(p, 40))))
                mstore(add(m, 0x64), signextend(2, shr(232, mload(add(p, 43)))))
                mstore(add(m, 0x84), a20(add(p, 46)))
                mstore(add(m, 0xa4), z)
                mstore(add(m, 0xc4), sub(0, amt))
                mstore(add(m, 0xe4), limit(z))
                mstore(add(m, 0x104), 0x120)
                mstore(add(m, 0x124), 0)
                if iszero(call(gas(), PM(), 0, m, 0x144, 0, 0x20)) { bubble() }
                if lt(returndatasize(), 0x20) { fail(0x50415254) }
                let d := mload(0)
                let a0 := sar(128, d)
                let a1 := signextend(15, d)
                let aIn := sub(0, a1)
                let aOut := a0
                if z {
                    aIn := sub(0, a0)
                    aOut := a1
                }
                if iszero(eq(aIn, amt)) { fail(0x50415254) }
                tstore(3, mul(aOut, sgt(aOut, 0)))
                q := add(p, 83)
            }

            function v4take(p) -> q {
                let x := u128(add(p, 40))
                switch shr(127, x)
                case 0 {
                    if iszero(x) { x := tload(3) if iszero(x) { fail(0x50415254) } }
                }
                default {
                    let debt := and(x, sub(shl(127, 1), 1))
                    let avail := tload(3)
                    if iszero(gt(avail, debt)) { fail(0x4c4f5353) }
                    x := sub(avail, debt)
                    tstore(3, x)
                }
                ext(PM(), 0, 0x0b0d9c09, a20(p), me(a20(add(p, 20))), x, 0x64)
                q := add(p, 56)
            }

            function v4pay(p) -> q {
                let c := a20(p)
                let x := u128(add(p, 20))
                switch shr(126, x)
                case 0 {
                    switch x
                    case 0 { ext(PM(), 0, 0xa5841194, c, 0, 0, 0x24) }
                    default { settle(PM(), c, x) }
                }
                case 1 {
                    let amt := tload(3)
                    if iszero(amt) { fail(0x50415254) }
                    settle(PM(), c, amt)
                }
                default {
                    let cap := and(x, sub(shl(127, 1), 1))
                    mstore(B(), shl(224, 0x11da60b4))
                    if iszero(call(gas(), PM(), 0, B(), 4, 0, 0x20)) { bubble() }
                    let got := mload(0)
                    switch cap
                    case 0 {
                        if iszero(got) { fail(0x50415254) }
                        tstore(3, got)
                    }
                    default {
                        if gt(got, cap) { ext(PM(), 0, 0x0b0d9c09, c, address(), sub(got, cap), 0x64) }
                    }
                }
                q := add(p, 36)
            }

            // V4 / PCS Infinity vault settlement of `amt` of currency c (0 = ETH)
            function settle(v, c, amt) {
                switch c
                case 0 { ext(v, amt, 0x11da60b4, 0, 0, 0, 4) }
                default {
                    ext(v, 0, 0xa5841194, c, 0, 0, 0x24)
                    pay(c, v, amt)
                    ext(v, 0, 0x11da60b4, 0, 0, 0, 4)
                }
            }

            function guard(p) -> q {
                let len := u16(add(p, 28))
                let d := add(p, 30)
                if iszero(staticcall(gas(), a20(p), d, len, 0, 0)) { bubble() }
                let m := S()
                returndatacopy(m, 0, returndatasize())
                if iszero(eq(shr(192, keccak256(m, returndatasize())), shr(192, mload(add(p, 20))))) { exit(p) }
                q := add(d, len)
            }

            function exit(p) {
                tstore(0, 0)
                mstore(0, sub(p, add(P(), 1)))
                return(0, 0x20)
            }

            function v2flash(p) -> q {
                let pair := a20(p)
                let len := u16(add(p, 52))
                let cb := add(p, 54)
                let m := S()
                mstore(m, shl(224, 0x022c0d9f))
                mstore(add(m, 4), u128(add(p, 20)))
                mstore(add(m, 0x24), u128(add(p, 36)))
                mstore(add(m, 0x44), address())
                mstore(add(m, 0x64), 0x80)
                mstore(add(m, 0x84), len)
                mcopy(add(m, 0xa4), cb, len)
                arm(pair, 3, 0, 0, cb, len)
                if iszero(call(gas(), pair, 0, m, add(0xa4, len), 0, 0)) { bubble() }
                tstore(1, 0)
                q := add(cb, len)
            }

            function curve(p) -> q {
                let pool := a20(p)
                let kind := byte(0, mload(add(p, 20)))
                let amt := u128(add(p, 43))
                let sel := 0x3df02124
                switch kind
                case 1 { sel := 0x5b41b908 }
                case 2 { sel := 0xa6417ed6 }
                case 3 { sel := 0x394747c5 }
                case 4 { sel := 0x7e3db030 }
                case 5 { sel := 0x29b244bb }
                case 6 { sel := 0x91695586 }
                if iszero(or(eq(kind, 4), eq(kind, 5))) { approve(a20(add(p, 23)), pool, amt) }
                let m := B()
                mstore(m, shl(224, sel))
                mstore(add(m, 4), byte(0, mload(add(p, 21))))
                mstore(add(m, 0x24), byte(0, mload(add(p, 22))))
                mstore(add(m, 0x44), amt)
                mstore(add(m, 0x64), 0)
                mstore(add(m, 0x84), mul(eq(kind, 6), not(0)))
                if iszero(call(gas(), pool, 0, m, add(0x84, shl(5, or(eq(kind, 3), eq(kind, 6)))), 0, 0)) { bubble() }
                if iszero(or(eq(kind, 4), eq(kind, 5))) { approve(a20(add(p, 23)), pool, 0) }
                q := add(p, 59)
            }

            function lb(p) -> q {
                let m := B()
                mstore(m, shl(224, 0x53c059a0))
                mstore(add(m, 4), byte(0, mload(add(p, 20))))
                mstore(add(m, 0x24), me(a20(add(p, 21))))
                if iszero(call(gas(), a20(p), 0, m, 0x44, 0, 0)) { bubble() }
                q := add(p, 41)
            }

            function dodo(p) -> q {
                let m := B()
                mstore(m, shl(224, 0xdd93f59a))
                if byte(0, mload(add(p, 20))) { mstore(m, shl(224, 0xbd6015b4)) }
                mstore(add(m, 4), me(a20(add(p, 21))))
                if iszero(call(gas(), a20(p), 0, m, 0x24, 0, 0)) { bubble() }
                q := add(p, 41)
            }

            // WooPP pool from program; captures realToAmount in tstore(3)
            function woofi(p) -> q {
                let amt := u128(add(p, 60))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let m := B()
                let r := me(a20(add(p, 76)))
                mstore(m, shl(224, 0x7dc20382))
                mstore(add(m, 4), a20(add(p, 20)))
                mstore(add(m, 0x24), a20(add(p, 40)))
                mstore(add(m, 0x44), amt)
                mstore(add(m, 0x64), 0)
                mstore(add(m, 0x84), r)
                mstore(add(m, 0xa4), r)
                if iszero(call(gas(), a20(p), 0, m, 0xc4, 0, 0x20)) { bubble() }
                tstore(3, mload(0))
                q := add(p, 96)
            }

            function mav(p) -> q {
                let m := B()
                mstore(m, shl(224, 0x3eece7db))
                mstore(add(m, 4), me(a20(add(p, 37))))
                mstore(add(m, 0x24), u128(add(p, 21)))
                mstore(add(m, 0x44), byte(0, mload(add(p, 20))))
                mstore(add(m, 0x64), 0)
                mstore(add(m, 0x84), signextend(3, shr(224, mload(add(p, 57)))))
                mstore(add(m, 0xa4), 0xc0)
                mstore(add(m, 0xc4), 0)
                if iszero(call(gas(), a20(p), 0, m, 0xe4, 0, 0)) { bubble() }
                used(0, u128(add(p, 21)))
                q := add(p, 61)
            }

            function virtu(p) -> q {
                let m := B()
                mstore(m, shl(224, 0xe9dcafaa))
                mstore(add(m, 4), u128(add(p, 20)))
                mstore(add(m, 0x24), a20(add(p, 36)))
                mstore(add(m, 0x44), me(a20(add(p, 56))))
                mstore(add(m, 0x64), 0x80)
                mstore(add(m, 0x84), 0)
                if iszero(call(gas(), a20(p), 0, m, 0xa4, 0, 0)) { bubble() }
                q := add(p, 76)
            }

            function six(target, sel, p, last) {
                let m := B()
                mstore(m, shl(224, sel))
                mstore(add(m, 4), a20(p))
                mstore(add(m, 0x24), a20(add(p, 20)))
                mstore(add(m, 0x44), u128(add(p, 40)))
                mstore(add(m, 0x64), 0)
                mstore(add(m, 0x84), me(a20(add(p, 56))))
                mstore(add(m, 0xa4), last)
                if iszero(call(gas(), target, 0, m, 0xc4, 0, 0)) { bubble() }
            }

            function pulled(p, sel, last) -> q {
                approve(a20(add(p, 20)), a20(p), u128(add(p, 60)))
                six(a20(p), sel, add(p, 20), last)
                approve(a20(add(p, 20)), a20(p), 0)
                q := add(p, 96)
            }

            function well(p) -> q { q := pulled(p, 0x978b24ed, not(0)) }
            function psm3(p) -> q { q := pulled(p, 0x1a019e37, 0) }
            function wombat(p) -> q { q := pulled(p, 0x9908fc8b, not(0)) }

            function balv2(p) -> q {
                let vault := a20(p)
                p := add(p, 20)
                let tin := a20(add(p, 32))
                let amt := u128(add(p, 72))
                approve(tin, vault, amt)
                let m := S()
                mstore(m, shl(224, 0x52bbbe29))
                mstore(add(m, 4), 0xe0)
                mstore(add(m, 0x24), address())
                mstore(add(m, 0x44), 0)
                mstore(add(m, 0x64), me(a20(add(p, 88))))
                mstore(add(m, 0x84), 0)
                mstore(add(m, 0xa4), 0)
                mstore(add(m, 0xc4), not(0))
                mstore(add(m, 0xe4), mload(p))
                mstore(add(m, 0x104), 0)
                mstore(add(m, 0x124), tin)
                mstore(add(m, 0x144), a20(add(p, 52)))
                mstore(add(m, 0x164), amt)
                mstore(add(m, 0x184), 0xc0)
                mstore(add(m, 0x1a4), 0)
                if iszero(call(gas(), vault, 0, m, 0x1c4, 0, 0)) { bubble() }
                approve(tin, vault, 0)
                q := add(p, 108)
            }

            function fluid(p) -> q {
                let pool := a20(p)
                let tin := a20(add(p, 20))
                let amt := u128(add(p, 41))
                let e := eq(tin, 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE)
                let v := mul(e, amt)
                if iszero(e) { approve(tin, pool, amt) }
                let m := B()
                mstore(m, shl(224, 0x2668dfaa))
                mstore(add(m, 4), byte(0, mload(add(p, 40))))
                mstore(add(m, 0x24), amt)
                mstore(add(m, 0x44), 0)
                mstore(add(m, 0x64), me(a20(add(p, 57))))
                if iszero(call(gas(), pool, v, m, 0x84, 0, 0)) { bubble() }
                if iszero(e) { approve(tin, pool, 0) }
                q := add(p, 77)
            }

            function dodo1(p) -> q {
                let pool := a20(p)
                let amt := u128(add(p, 41))
                approve(a20(add(p, 20)), pool, amt)
                let m := B()
                switch byte(0, mload(add(p, 40)))
                case 1 {
                    mstore(m, shl(224, 0x8dae7333))
                    mstore(add(m, 4), amt)
                    mstore(add(m, 0x24), 0)
                }
                default {
                    mstore(m, shl(224, 0xe67ce706))
                    mstore(add(m, 4), u128(add(p, 57)))
                    mstore(add(m, 0x24), amt)
                }
                mstore(add(m, 0x44), 0x60)
                mstore(add(m, 0x64), 0)
                if iszero(call(gas(), pool, 0, m, 0x84, 0, 0)) { bubble() }
                approve(a20(add(p, 20)), pool, 0)
                q := add(p, 73)
            }

            function cbswap(pool, m, n, cb, len, ow) -> q {
                arm(pool, 2, 0, ow, cb, len)
                if iszero(call(gas(), pool, 0, m, n, 0, 0x40)) { bubble() }
                tstore(1, 0)
                q := add(cb, len)
            }

            function elastic(p) -> q {
                let z := byte(0, mload(add(p, 20)))
                let len := u16(add(p, 57))
                let m := S()
                mstore(m, shl(224, 0x24b31a0c))
                mstore(add(m, 4), me(a20(add(p, 21))))
                mstore(add(m, 0x24), u128(add(p, 41)))
                mstore(add(m, 0x44), z)
                mstore(add(m, 0x64), limit(z))
                mstore(add(m, 0x84), 0xa0)
                mstore(add(m, 0xa4), len)
                mcopy(add(m, 0xc4), add(p, 59), len)
                q := cbswap(a20(p), m, add(0xc4, len), add(p, 59), len, 0)
                used(iszero(z), u128(add(p, 41)))
            }

            function izi(p) -> q {
                let len := u16(add(p, 60))
                let m := S()
                mstore(m, shl(224, 0x2c481252))
                if byte(0, mload(add(p, 20))) { mstore(m, shl(224, 0x857f812f)) }
                mstore(add(m, 4), me(a20(add(p, 21))))
                mstore(add(m, 0x24), u128(add(p, 41)))
                mstore(add(m, 0x44), signextend(2, shr(232, mload(add(p, 57)))))
                mstore(add(m, 0x64), 0x80)
                mstore(add(m, 0x84), len)
                mcopy(add(m, 0xa4), add(p, 62), len)
                q := cbswap(a20(p), m, add(0xa4, len), add(p, 62), len, 0)
                mstore(0, shl(224, 0xc19d93fb))
                if iszero(staticcall(gas(), a20(p), 0, 4, 0, 0x40)) { bubble() }
                if eq(signextend(2, mload(0x20)), signextend(2, shr(232, mload(add(p, 57))))) { fail(0x50415254) }
            }

            function metric(p) -> q {
                let f := byte(0, mload(add(p, 20)))
                let z := and(f, 1)
                let amt := u128(add(p, 41))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let len := u16(add(p, 57))
                let eo := add(0xe0, and(add(len, 31), not(31)))
                let m := S()
                mstore(m, shl(224, 0xe24f0884))
                mstore(add(m, 4), me(a20(add(p, 21))))
                mstore(add(m, 0x24), z)
                mstore(add(m, 0x44), amt)
                mstore(add(m, 0x64), mul(iszero(z), 0xffffffffffffffffffffffffffffffff))
                mstore(add(m, 0x84), 0xc0)
                mstore(add(m, 0xa4), eo)
                mstore(add(m, 0xc4), len)
                mstore(add(m, add(0xc4, and(add(len, 31), not(31)))), 0)
                mcopy(add(m, 0xe4), add(p, 59), len)
                mstore(add(m, add(4, eo)), 0)
                q := cbswap(a20(p), m, add(0x24, eo), add(p, 59), len, mul(iszero(iszero(and(f, 2))), add(1, z)))
                used_out(iszero(z), amt)
            }

            function shark(p) -> q {
                let z := byte(0, mload(add(p, 20)))
                let amt := u128(add(p, 41))
                let len := u16(add(p, 77))
                let cb := add(p, 79)
                let m := S()
                mstore(m, shl(224, 0xe323eb0e))
                mstore(add(m, 4), 0x20)
                mstore(add(m, 0x24), me(a20(add(p, 21))))
                mstore(add(m, 0x44), a20(add(p, 57)))
                mstore(add(m, 0x64), amt)
                mstore(add(m, 0x84), 1)
                mstore(add(m, 0xa4), z)
                mstore(add(m, 0xc4), 0xc0)
                mstore(add(m, 0xe4), len)
                mcopy(add(m, 0x104), cb, len)
                q := cbswap(a20(p), m, add(0x104, len), cb, len, 0)
                used(iszero(z), sub(0, amt))
            }

            function dfx(p) -> q {
                let pool := a20(p)
                let amt := u128(add(p, 60))
                approve(a20(add(p, 20)), pool, amt)
                let m := B()
                mstore(m, shl(224, 0x0b2583c8))
                mstore(add(m, 4), a20(add(p, 20)))
                mstore(add(m, 0x24), a20(add(p, 40)))
                mstore(add(m, 0x44), amt)
                mstore(add(m, 0x64), 0)
                mstore(add(m, 0x84), not(0))
                if iszero(call(gas(), pool, 0, m, 0xa4, 0, 0)) { bubble() }
                approve(a20(add(p, 20)), pool, 0)
                q := add(p, 76)
            }

            function lock(p) -> q {
                let k := byte(0, mload(p))
                let t := a20(add(p, 1))
                let len := u16(add(p, 21))
                let cb := add(p, 23)
                let m := S()
                let sel := 0x81548319
                let mode := 0
                let ret := 1
                let pre := 0
                let n := 0x44
                switch k
                case 2 {
                    sel := 0x48c89491
                    mode := 0x80
                    ret := 0
                    pre := 4
                }
                case 3 {
                    sel := 0xf83d08ba
                    mode := 0x81
                    ret := 0
                    n := 4
                }
                mstore(m, shl(224, sel))
                mstore(add(m, 4), 0x20)
                mstore(add(m, 0x24), add(len, pre))
                mstore(add(m, n), 0)
                mcopy(add(m, add(n, pre)), cb, len)
                arm(t, mode, ret, 0, cb, len)
                if iszero(call(gas(), t, 0, m, add(n, add(pre, len)), 0, 0)) { bubble() }
                tstore(1, 0)
                q := add(cb, len)
            }

            function balv3(p) -> q {
                let vault := caller()
                let tin := a20(add(p, 20))
                let tout := a20(add(p, 40))
                let amt := u128(add(p, 60))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let m := S()
                mstore(m, shl(224, 0x2bfb780c))
                mstore(add(m, 4), 0x20)
                mstore(add(m, 0x24), 0)
                mstore(add(m, 0x44), a20(p))
                mstore(add(m, 0x64), tin)
                mstore(add(m, 0x84), tout)
                mstore(add(m, 0xa4), amt)
                mstore(add(m, 0xc4), 0)
                mstore(add(m, 0xe4), 0xe0)
                mstore(add(m, 0x104), 0)
                if iszero(call(gas(), vault, 0, m, 0x124, m, 0x60)) { bubble() }
                let amtIn := mload(add(m, 0x20))
                let amtOut := mload(add(m, 0x40))
                pay(tin, vault, amtIn)
                ext(vault, 0, 0x15afd409, tin, amtIn, 0, 0x44)
                ext(vault, 0, 0xae639329, tout, me(a20(add(p, 76))), amtOut, 0x64)
                tstore(3, amtOut)
                q := add(p, 96)
            }

            function ekubo(p) -> q {
                let core := caller()
                let t0 := a20(p)
                let zf := byte(0, mload(add(p, 72)))
                let amt := u128(add(p, 73))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let m := S()
                mstore(m, 0)
                mstore(add(m, 4), t0)
                mstore(add(m, 0x24), a20(add(p, 20)))
                mstore(add(m, 0x44), mload(add(p, 40)))
                let par := or(or(shl(32, amt), 0x7fffffff), shl(31, iszero(zf)))
                switch zf
                case 0 { par := or(par, shl(160, 79227682466138141934206691491)) }
                default { par := or(par, shl(160, 4611797791050542631)) }
                mstore(add(m, 0x64), par)
                let v := mul(and(zf, iszero(t0)), amt)
                if iszero(call(gas(), core, v, m, 0x84, m, 0x40)) { bubble() }
                let d := mload(m)
                let a0 := sar(128, d)
                let a1 := signextend(15, d)
                let tin := t0
                let tout := a20(add(p, 20))
                let amtIn := a0
                let amtOut := sub(0, a1)
                if iszero(zf) {
                    tin := tout
                    tout := t0
                    amtIn := a1
                    amtOut := sub(0, a0)
                }
                if iszero(eq(amtIn, amt)) { fail(0x50415254) }
                if tin {
                    ext(core, 0, 0xf9b6a796, tin, 0, 0, 0x24)
                    pay(tin, core, amt)
                    ext(core, 0, 0x12e103f1, tin, 0, 0, 0x24)
                }
                mstore(m, shl(224, 0x3ccfd60b))
                mstore(add(m, 4), shl(96, tout))
                mstore(add(m, 24), shl(96, me(a20(add(p, 89)))))
                mstore(add(m, 44), shl(128, amtOut))
                if iszero(call(gas(), core, 0, m, 60, 0, 0)) { bubble() }
                tstore(3, amtOut)
                q := add(p, 109)
            }

            function pcs(p) -> q {
                let f := byte(0, mload(add(p, 68)))
                let zf := and(f, 1)
                let amt := u128(add(p, 69))
                if iszero(amt) { amt := tload(3) }
                if iszero(amt) { fail(0x50415254) }
                let c0 := a20(add(p, 20))
                let c1 := a20(add(p, 40))
                let m := S()
                mstore(m, shl(224, 0xcd0cc1ce))
                if and(f, 2) { mstore(m, shl(224, 0x911a63b7)) }
                mstore(add(m, 4), c0)
                mstore(add(m, 0x24), c1)
                mstore(add(m, 0x44), mul(a20(add(p, 105)), iszero(iszero(and(f, 4)))))
                mstore(add(m, 0x64), a20(p))
                mstore(add(m, 0x84), shr(232, mload(add(p, 60))))
                mstore(add(m, 0xa4), shr(216, mload(add(p, 63))))
                mstore(add(m, 0xc4), zf)
                mstore(add(m, 0xe4), sub(0, amt))
                let n := 0x144
                switch and(f, 2)
                case 0 {
                    mstore(add(m, 0x104), limit(zf))
                    mstore(add(m, 0x124), 0x140)
                    mstore(add(m, 0x144), 0)
                    n := 0x164
                }
                default {
                    mstore(add(m, 0x104), 0x120)
                    mstore(add(m, 0x124), 0)
                }
                if iszero(call(gas(), a20(p), 0, m, n, m, 0x20)) { bubble() }
                let d := mload(m)
                let a0 := sar(128, d)
                let a1 := signextend(15, d)
                let tin := c0
                let tout := c1
                let amtIn := sub(0, a0)
                let amtOut := a1
                if iszero(zf) {
                    tin := c1
                    tout := c0
                    amtIn := sub(0, a1)
                    amtOut := a0
                }
                if iszero(eq(amtIn, amt)) { fail(0x50415254) }
                let vault := caller()
                settle(vault, tin, amt)
                ext(vault, 0, 0x0b0d9c09, tout, me(a20(add(p, 85))), amtOut, 0x64)
                tstore(3, amtOut)
                q := add(p, add(105, mul(20, iszero(iszero(and(f, 4))))))
            }

            function approve(token, spender, amount) {
                let m := B()
                mstore(m, shl(224, 0x095ea7b3))
                mstore(add(m, 4), spender)
                mstore(add(m, 0x24), amount)
                if iszero(call(gas(), token, 0, m, 0x44, m, 0x20)) { bubble() }
                if iszero(or(iszero(returndatasize()), eq(mload(m), 1))) { fail(0x415050) }
            }

            function pay(token, to, amount) {
                if iszero(token) {
                    if iszero(call(gas(), to, amount, 0, 0, 0, 0)) { bubble() }
                    leave
                }
                let m := B()
                mstore(m, shl(224, 0xa9059cbb))
                mstore(add(m, 4), to)
                mstore(add(m, 0x24), amount)
                if iszero(call(gas(), token, 0, m, 0x44, m, 0x20)) { bubble() }
                if iszero(or(iszero(returndatasize()), eq(mload(m), 1))) { fail(0x504159) }
            }

            function bal(token) -> b {
                b := selfbalance()
                if token {
                    let m := B()
                    mstore(m, shl(224, 0x70a08231))
                    mstore(add(m, 4), address())
                    if iszero(staticcall(gas(), token, m, 0x24, 0, 0x20)) { bubble() }
                    b := mload(0)
                }
            }

            function ext(to, v, sel, a, b, c, n) {
                let m := B()
                mstore(m, shl(224, sel))
                mstore(add(m, 4), a)
                mstore(add(m, 0x24), b)
                mstore(add(m, 0x44), c)
                if iszero(call(gas(), to, v, m, n, 0, 0)) { bubble() }
            }

            function limit(z) -> l {
                l := 1461446703485210103287273052203988822378723970341
                if z { l := 4295128740 }
            }

            function used(i, x) {
                returndatacopy(0, shl(5, i), 0x20)
                if iszero(eq(mload(0), x)) { fail(0x50415254) }
            }

            function used_out(inIdx, x) {
                if or(lt(returndatasize(), 0x40), iszero(eq(mload(shl(5, inIdx)), x))) { fail(0x50415254) }
                let outAmt := sub(0, mload(shl(5, iszero(inIdx))))
                tstore(3, mul(outAmt, sgt(outAmt, 0)))
            }

            function fail(code) {
                mstore(0, shl(224, code))
                revert(0, 4)
            }

            function bubble() {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
        }
    }
}
