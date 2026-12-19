# Independent implementation of the encodings and labels of SPEC.md sections 3 to 6, for the KAT,
# including the re-encoding of a devtool ZPQM policy as ZIP 48's Z48P for the policy hash.
# python3 tests/vectors/cosign-encoding.py tests/vectors/cosign-encoding-inputs.json tests/vectors/cosign-encoding.json
#
# It reads only the public cards of two test identities. Signatures are randomized (ML-DSA is
# hedged), so the vector gives the exact bytes that each signature covers, with its context;
# tests/vectors.rs checks that the implementation's signatures verify over exactly those bytes.
import hashlib, json, struct, sys

def H(person, *parts):
    assert len(person) == 16
    h = hashlib.blake2b(digest_size=32, person=person)
    for p in parts: h.update(p)
    return h.digest()

def u8(v): return struct.pack('<B', v)
def u16(v): return struct.pack('<H', v)
def u32(v): return struct.pack('<I', v)
def u64(v): return struct.pack('<Q', v)

SIGNATURE_LEN = 3309 + 64                         # mldsaSig[3309] || Ed25519 signature[64]
HEADER_LEN = 4 + 1 + 1 + 1 + 4 * 32 + 8 + 8 + 2 + 2 + 4 + 32
MAX_SEALED = 262144 - 44
OVERHEAD = 4 + 1 + 1120 + 16
MAX_FRAME = MAX_SEALED - OVERHEAD
CHUNK_LEN = MAX_FRAME - HEADER_LEN - SIGNATURE_LEN
MAX_PAYLOAD = 1 << 20
assert (SIGNATURE_LEN, HEADER_LEN, MAX_FRAME, CHUNK_LEN) == (3373, 191, 260959, 257395)

NETWORK = 1                                       # ZIP 48: Testnet and regtest
KINDS = {'KeyBatch': 1, 'PolicyProposal': 2, 'PolicyAck': 3, 'PcztProposal': 4,
         'SignedCopy': 5, 'Status': 6, 'Ready': 7, 'Refuse': 8}

LABELS = [
    # (bytes, where it is used)
    (b'ZCSG', 'magic of a signed frame'),
    (b'ZCSE', 'magic of an encrypted frame'),
    (b'ZCosignIdentity3', 'BLAKE2b-256 personalization: fingerprint'),
    (b'ZCosignKemKey__3', 'BLAKE2b-256 personalization: kem_key_hash'),
    (b'ZCosignSession_3', 'BLAKE2b-256 personalization: session'),
    (b'ZCosignPayload_1', 'BLAKE2b-256 personalization: payload_hash'),
    (b'ZCosignKemBind_3', 'BLAKE2b-256 personalization: HKDF salt over the KEM ciphertext'),
    (b'ZCosignKeyBatch1', 'BLAKE2b-256 personalization: batch_digest'),
    (b'ZCosignProposal1', 'BLAKE2b-256 personalization: proposal_id'),
    (b'ZCosignAckList_3', 'BLAKE2b-256 personalization: Ready transcript'),
    (b'ZcashZIP48Policy', 'BLAKE2b-256 personalization: policy hash (ZIP 48 Wallet policy hash over Z48P)'),
    (b'zunker-cosign/v3/card', 'signature context: card statement'),
    (b'zunker-cosign/v3/frame', 'signature context: frame'),
    (b'zunker-cosign/v3/policy-ack', 'signature context: PolicyAck'),
    (b'zunker-cosign/v3/ready', 'signature context: Ready'),
    (b'zunker-cosign/v3/frame-key', 'HKDF-SHA-256 info prefix: frame key and nonce'),
    (b'CompositeAlgorithmSignatures2025', 'RFC 10073 Prefix'),
    (b'COMPSIG-MLDSA65-Ed25519-SHA512', 'RFC 10073 Label, also the ML-DSA context'),
]

def fingerprint(card):
    key = bytes.fromhex(card['signing_key'])
    assert len(key) == 1984
    return H(b'ZCosignIdentity3', key)

def card_statement(card):
    name = card['name'].encode('ascii')
    address = bytes.fromhex(card['transport_address'])
    assert 1 <= len(name) <= 32 and 1 <= len(address) <= 1024 and card['kem_epoch'] == 0
    return (fingerprint(card) + u8(len(name)) + name + u16(len(address)) + address
            + kem_key_hash(card) + u32(card['kem_epoch']) + u64(card['kem_not_after']))

# ZIP 374 varint, and the re-encoding of a devtool ZPQM version 1 policy as ZIP 48's Z48P.
def varint(n):
    out = b''
    while True:
        b, n = n & 0x7f, n >> 7
        if n == 0: return out + bytes([b])
        out += bytes([b | 0x80])

def compact_size(buf, at):
    first = buf[at]
    if first < 0xfd: return first, at + 1
    size, low = {0xfd: (2, 0xfd), 0xfe: (4, 0x10000), 0xff: (8, 0x100000000)}[first]
    value = int.from_bytes(buf[at + 1:at + 1 + size], 'little')
    assert value >= low
    return value, at + 1 + size

def z48p_of_zpqm(p):
    assert p[:6] == b'ZPQM\x01\x03'
    network, coin = {0: (0, 133), 1: (1, 1), 2: (1, 1)}[p[6]]
    n, at = compact_size(p, 7); at += n                       # wallet name
    required, count = p[at], p[at + 1]; at += 2
    assert 2 <= count <= 20 and 1 <= required <= count
    out = b'Z48P' + u32(1) + bytes([network, 0, 1, required]) + varint(count)
    for _ in range(count):
        n, at = compact_size(p, at); at += n                  # cosigner name
        seed, account = p[at:at + 32], int.from_bytes(p[at + 32:at + 36], 'little')
        script, mode = int.from_bytes(p[at + 36:at + 40], 'little'), p[at + 40]
        at += 41
        assert script == 133273 and mode in (0, 1) and account < 1 << 31
        keys, at = compact_size(p, at)
        out += b'\x01' + seed + varint(48) + varint(5)
        out += b''.join(varint(e) for e in [coin, account, 133273, 0, 0]) + bytes([1, mode])
        out += varint(keys) + p[at:at + 40 * keys]
        at += 40 * keys
    assert at == len(p)
    return out

def zpqm_policy(network, wallet, required, cosigners):
    out = b'ZPQM\x01\x03' + bytes([network, len(wallet)]) + wallet + bytes([required, len(cosigners)])
    for name, seed, account, mode, keys in cosigners:
        out += bytes([len(name)]) + name + seed + u32(account) + u32(133273) + bytes([mode, len(keys)])
        out += b''.join(keys)
    return out

def kem_key_hash(card):
    key = bytes.fromhex(card['kem_key'])
    assert len(key) == 1216
    return H(b'ZCosignKemKey__3', key)

def header(kind, network, session, policy, sender, recipient, seq, created, index, count, total, digest):
    out = b'ZCSG' + u8(3) + u8(KINDS[kind]) + u8(network) + session + policy + sender + recipient
    out += u64(seq) + u64(created) + u16(index) + u16(count) + u32(total) + digest
    assert len(out) == HEADER_LEN
    return out

def frames(kind, network, session, policy, sender, recipient, seq, created, payload):
    """The signed bytes of each frame (everything before its signature)."""
    assert 1 <= len(payload) <= MAX_PAYLOAD
    count = -(-len(payload) // CHUNK_LEN)
    digest = H(b'ZCosignPayload_1', payload)
    out = []
    for index in range(count):
        chunk = payload[index * CHUNK_LEN:(index + 1) * CHUNK_LEN]
        out.append(header(kind, network, session, policy, sender, recipient, seq, created,
                          index, count, len(payload), digest) + chunk)
    return out

inputs = json.load(open(sys.argv[1]))
cards = [p['card'] for p in inputs['parties']]
assert [c['format'] for c in cards] == ['zunker-cosign-card-3'] * 2
alice, bob = cards
fp = {c['name']: fingerprint(c) for c in cards}
roster = sorted(cards, key=fingerprint)
roster_fps = [fingerprint(c) for c in roster]

card_out = []
for c in cards:
    statement = card_statement(c)
    card_out.append({'name': c['name'], 'fingerprint': fingerprint(c).hex(),
                     'fingerprint_grouped': '-'.join(fingerprint(c).hex()[i:i + 8] for i in range(0, 64, 8)),
                     'kem_key_hash': kem_key_hash(c).hex(), 'card_statement': statement.hex()})

# Session (SPEC.md section 4).
network, wallet, k, keys = NETWORK, b'Vector wallet', 2, 3
code = bytes(range(0xa0, 0xb0))
coordinator = fp['Alice']
session_preimage = (u8(network) + u8(len(wallet)) + wallet + u8(k) + u8(len(roster)) + u32(keys)
                    + b''.join(roster_fps) + coordinator + code)
session = H(b'ZCosignSession_3', session_preimage)

# Messages (SPEC.md section 6). The batches and the policy are opaque here: only their hashes matter.
batch = {'Alice': b'ZPQM\x01\x02\x01\x05Alice' + bytes(range(32)),
         'Bob': b'ZPQM\x01\x02\x01\x03Bob' + bytes(range(32, 64))}
digests = [H(b'ZCosignKeyBatch1', batch[c['name']]) for c in roster]
# The policy: ZIP 48's "Encoded wallet policy on Testnet", as devtool would write it (ZPQM, regtest).
policy = zpqm_policy(2, b'Wallet', 1, [(b'Alice', b'\x07' * 32, 3, 0, [b'\x03' * 40, b'\x02' * 40]),
                                     (b'Bob', b'\x06' * 32, 3, 1, [b'\x01' * 40])])
z48p = z48p_of_zpqm(policy)
assert len(z48p) == 223
policy_hash = H(b'ZcashZIP48Policy', z48p)
assert policy_hash.hex() == '74d66bbbe5e0b6be0f006ffe58de8d5316327a04edc90503e18bbc23d1a15cbb'  # ZIP 48
ack_statement = session + policy_hash + b''.join(digests)
ack_unsigned = policy_hash + b''.join(digests)
ack_len = 32 + 32 * len(roster) + SIGNATURE_LEN
transcript = H(b'ZCosignAckList_3', session, policy_hash,
               b''.join(f + policy_hash + b''.join(digests) for f in roster_fps))
ready_message = session + policy_hash + transcript
ready_len = 32 + len(roster) * ack_len + SIGNATURE_LEN
pczt = b'PCZT' + bytes(range(16))
proposal_id = H(b'ZCosignProposal1', pczt)
txid = bytes(range(0x40, 0x60))
status = u8(3) + proposal_id + txid
signed_copy = proposal_id + pczt
refuse_plain = u8(2) + bytes(32) + u8(0)                      # PolicyMismatch, no evidence
dummy_ack = ack_unsigned + b'\x5a' * SIGNATURE_LEN            # decoding does not verify
body = fp['Bob'] + dummy_ack
refuse_ack = u8(3) + fp['Bob'] + u8(1) + u8(1) + u32(len(body)) + body   # AckMismatch, one Ack

# Frames (SPEC.md section 5).
key_batch_frame = frames('KeyBatch', network, session, bytes(32), fp['Alice'], fp['Bob'],
                         1, 1766000100, batch['Alice'])
assert len(key_batch_frame) == 1
long_payload = bytes((i * 7 + 3) % 256 for i in range(CHUNK_LEN + 1))
long_frames = frames('PcztProposal', network, session, policy_hash, fp['Alice'], fp['Bob'],
                     2, 1766000200, long_payload)
splits = []
for total in [1, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 2 * CHUNK_LEN, 2 * CHUNK_LEN + 1, MAX_PAYLOAD]:
    count = -(-total // CHUNK_LEN)
    splits.append({'total': total, 'count': count, 'last_chunk': total - (count - 1) * CHUNK_LEN})

json.dump({
    'comment': 'SPEC.md sections 3 to 6, computed by an independent Python implementation from the '
               'cards in tests/vectors/cosign-encoding-inputs.json. Signatures are randomized: '
               '*_statement and *_message are the exact bytes signed, under the given context.',
    'constants': {'header_len': HEADER_LEN, 'signature_len': SIGNATURE_LEN, 'encryption_overhead': OVERHEAD,
                  'max_sealed': MAX_SEALED, 'max_frame': MAX_FRAME, 'chunk_len': CHUNK_LEN,
                  'max_payload': MAX_PAYLOAD, 'network_byte': NETWORK},
    'labels': [{'ascii': l.decode(), 'hex': l.hex(), 'use': use} for l, use in LABELS],
    'cards': card_out,
    'session': {'network': network, 'name': wallet.decode(), 'k': k, 'n': len(roster), 'keys': keys,
                'roster': [f.hex() for f in roster_fps], 'coordinator': coordinator.hex(),
                'code': code.hex(), 'preimage': session_preimage.hex(), 'session': session.hex()},
    'messages': {
        'batches': {n: b.hex() for n, b in batch.items()},
        'batch_digests': [d.hex() for d in digests],
        'policy': policy.hex(), 'policy_z48p': z48p.hex(), 'policy_hash': policy_hash.hex(),
        'ack_context': 'zunker-cosign/v3/policy-ack', 'ack_statement': ack_statement.hex(),
        'ack_unsigned_prefix': ack_unsigned.hex(), 'ack_len': ack_len,
        'ready_context': 'zunker-cosign/v3/ready', 'transcript': transcript.hex(),
        'ready_message': ready_message.hex(), 'ready_len': ready_len,
        'pczt': pczt.hex(), 'proposal_id': proposal_id.hex(), 'txid': txid.hex(),
        'status': status.hex(), 'signed_copy': signed_copy.hex(),
        'refuse_policy_mismatch': refuse_plain.hex(), 'refuse_ack_mismatch': refuse_ack.hex(),
        'refuse_ack_mismatch_evidence_ack': dummy_ack.hex(),
    },
    'frames': {
        'frame_context': 'zunker-cosign/v3/frame',
        'key_batch': {'kind': 1, 'sender': 'Alice', 'recipient': 'Bob', 'seq': 1, 'created': 1766000100,
                      'policy': bytes(32).hex(), 'payload': batch['Alice'].hex(),
                      'signed': key_batch_frame[0].hex()},
        'two_chunks': {'kind': 4, 'sender': 'Alice', 'recipient': 'Bob', 'seq': 2, 'created': 1766000200,
                       'policy': policy_hash.hex(), 'payload': 'bytes (i * 7 + 3) mod 256 for i in 0..257396',
                       'payload_hash': H(b'ZCosignPayload_1', long_payload).hex(),
                       'headers': [f[:HEADER_LEN].hex() for f in long_frames],
                       'chunk_lens': [len(f) - HEADER_LEN for f in long_frames]},
        'splits': splits,
    },
}, open(sys.argv[2], 'w'), indent=2)
open(sys.argv[2], 'a').write('\n')
print('ok')
