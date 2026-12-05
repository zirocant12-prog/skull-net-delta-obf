import random


def rand_name(n: int = 12) -> str:
    pool = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "_" + "".join(random.choice(pool) for _ in range(n))


def compute_lua_checksum(encoded_list: list[int], salt: int) -> int:
    acc = (salt * 131 + 77) % 1000000007
    for idx, val in enumerate(encoded_list, start=1):
        acc = ((acc * 33) + val + (idx * 29)) % 1000000007
    return acc


def compute_plain_digest(raw_bytes: bytes, salt: int) -> int:
    h1 = (salt * 257 + 19) % 1000000007
    h2 = (salt * 137 + 89) % 65521
    for idx, b in enumerate(raw_bytes, start=1):
        h1 = ((h1 * 131) + b + (idx * 37)) % 1000000007
        h2 = ((h2 * 65) + (b ^ ((idx + salt) & 0xFF)) + idx) % 65521
    return (h1 ^ (h2 * 4099)) % 1000000007


def _single_delta_pass(lua_src: str) -> str:
    raw = lua_src.encode("utf-8")
    key = random.randint(31, 227)
    step = random.randint(13, 73)
    salt = random.randint(101, 997)
    psalt = random.randint(113, 983)
    st = key % 251

    encoded = []
    for idx, b in enumerate(raw, start=1):
        st = (st + step + (idx * 19)) % 251
        rot = ((b * 16) % 256) + (b // 16)
        encoded.append((rot ^ st) & 0xFF)

    expected_enc_sum = compute_lua_checksum(encoded, salt)
    expected_plain_dig = compute_plain_digest(raw, psalt)

    # Secondary chain lock na nakadepende sa parehong checksums
    lock_seed = ((expected_enc_sum % 9973) * 97 + (expected_plain_dig % 7919) + salt * 13) % 1000000007

    v_tbl = rand_name(12)
    v_k = rand_name(10)
    v_s = rand_name(10)
    v_salt = rand_name(10)
    v_psalt = rand_name(10)
    v_exp_e = rand_name(10)
    v_exp_p = rand_name(10)
    v_lseed = rand_name(10)
    v_chk = rand_name(10)
    v_st = rand_name(10)
    v_out = rand_name(10)
    v_i = rand_name(9)
    v_x = rand_name(9)
    v_r = rand_name(9)
    v_src = rand_name(11)
    v_pchk1 = rand_name(10)
    v_pchk2 = rand_name(10)
    v_pcomb = rand_name(10)
    v_fn = rand_name(12)

    csv_bytes = ",".join(str(x) for x in encoded)

    return f"""return (function()
\tlocal _bx = function(a, b)
\t\tlocal r, p = 0, 1
\t\twhile a > 0 or b > 0 do
\t\t\tif (a % 2) ~= (b % 2) then r = r + p end
\t\t\ta, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
\t\tend
\t\treturn r
\tend

\tlocal _tc = table.concat
\tlocal _sc = string.char
\tlocal _sb = string.byte
\tlocal _mf = math.floor
\tlocal _ls = (getfenv and getfenv(0) and getfenv(0).loadstring) or loadstring or load

\tif type(_tc) ~= "function" or type(_sc) ~= "function" or type(_sb) ~= "function" or type(_mf) ~= "function" or type(_ls) ~= "function" then
\t\terror("[ANTI-TAMPER] Core runtime functions tampered!")
\tend

\t-- Self-check ng helper arithmetic para hindi ma-hook nang basta-basta
\tif _mf(7.9) ~= 7 or _bx(170, 85) ~= 255 then
\t\terror("[ANTI-TAMPER] Arithmetic integrity failed!")
\tend

\tlocal {v_tbl} = {{{csv_bytes}}}
\tlocal {v_k} = {key}
\tlocal {v_s} = {step}
\tlocal {v_salt} = {salt}
\tlocal {v_psalt} = {psalt}
\tlocal {v_exp_e} = {expected_enc_sum}
\tlocal {v_exp_p} = {expected_plain_dig}
\tlocal {v_lseed} = {lock_seed}

\t-- 1) Check encoded payload checksum
\tlocal {v_chk} = ({v_salt} * 131 + 77) % 1000000007
\tfor {v_i} = 1, #{v_tbl} do
\t\t{v_chk} = (({v_chk} * 33) + {v_tbl}[{v_i}] + ({v_i} * 29)) % 1000000007
\tend
\tif {v_chk} ~= {v_exp_e} then
\t\terror("[ANTI-TAMPER] Encoded payload checksum mismatch!")
\tend

\t-- 2) Decode payload using state-coupled chain
\tlocal {v_st} = ({v_k} + ({v_exp_e} % 31)) % 251
\t{v_st} = {v_k} % 251
\tlocal {v_out} = {{}}
\tfor {v_i} = 1, #{v_tbl} do
\t\t{v_st} = ({v_st} + {v_s} + ({v_i} * 19)) % 251
\t\tlocal {v_x} = _bx({v_tbl}[{v_i}], {v_st})
\t\tlocal {v_r} = (({v_x} * 16) % 256) + _mf({v_x} / 16)
\t\t{v_out}[{v_i}] = _sc({v_r})
\tend

\tlocal {v_src} = _tc({v_out})
\tfor {v_i} = 1, #{v_out} do {v_out}[{v_i}] = nil end
\t{v_out} = nil

\t-- 3) Verify decoded plaintext digest + combined lock seed
\tlocal {v_pchk1} = ({v_psalt} * 257 + 19) % 1000000007
\tlocal {v_pchk2} = ({v_psalt} * 137 + 89) % 65521
\tfor {v_i} = 1, #{v_src} do
\t\tlocal bval = _sb({v_src}, {v_i})
\t\t{v_pchk1} = (({v_pchk1} * 131) + bval + ({v_i} * 37)) % 1000000007
\t\t{v_pchk2} = (({v_pchk2} * 65) + _bx(bval, (({v_i} + {v_psalt}) % 256)) + {v_i}) % 65521
\tend
\tlocal {v_pcomb} = _bx({v_pchk1}, ({v_pchk2} * 4099) % 1000000007) % 1000000007
\tif {v_pcomb} ~= {v_exp_p} then
\t\terror("[ANTI-TAMPER] Decoded script tampered!")
\tend

\tlocal expected_lock = (({v_exp_e} % 9973) * 97 + ({v_exp_p} % 7919) + {v_salt} * 13) % 1000000007
\tif expected_lock ~= {v_lseed} then
\t\terror("[ANTI-TAMPER] Seal chain broken!")
\tend

\tlocal {v_fn} = _ls({v_src})
\t{v_src} = nil
\tif type({v_fn}) ~= "function" then
\t\terror("[ANTI-TAMPER] Payload compile failed!")
\tend
\treturn {v_fn}()
end)()
"""


def obfuscate_for_delta(lua_src: str, rounds: int = 1) -> str:
    rounds = max(1, min(3, int(rounds)))
    payload = lua_src
    for _ in range(rounds):
        payload = _single_delta_pass(payload)
    return payload
