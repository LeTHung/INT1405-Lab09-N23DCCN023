"""KDC, resource server and client are three independent socket processes."""
import base64
import hashlib
import hmac
import json
import multiprocessing as mp
import secrets
import socket
import socketserver
import time
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def b64(data):
    return base64.b64encode(data).decode()


def unb64(data):
    return base64.b64decode(data, validate=True)


def seal(key, value, context):
    """Encrypt-then-MAC, independent encryption/MAC keys, bound context."""
    enc = hmac.digest(key, b'encryption:' + context.encode(), 'sha256')
    mac = hmac.digest(key, b'authentication:' + context.encode(), 'sha256')
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    raw = json.dumps(value, sort_keys=True).encode()
    padded = padder.update(raw) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    tag = hmac.digest(mac, context.encode() + iv + ciphertext, 'sha256')
    return {'iv': b64(iv), 'ciphertext': b64(ciphertext), 'hmac': b64(tag)}


def open_box(key, box, context):
    enc = hmac.digest(key, b'encryption:' + context.encode(), 'sha256')
    mac = hmac.digest(key, b'authentication:' + context.encode(), 'sha256')
    iv, ciphertext, tag = (unb64(box[x]) for x in ('iv', 'ciphertext', 'hmac'))
    expected = hmac.digest(mac, context.encode() + iv + ciphertext, 'sha256')
    if not hmac.compare_digest(tag, expected):
        raise ValueError('HMAC rejected before decryption')
    decryptor = Cipher(algorithms.AES(enc), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return json.loads(unpadder.update(padded) + unpadder.finalize())


def rpc(address, request):
    with socket.create_connection(address, timeout=4) as sock:
        with sock.makefile('rwb') as stream:
            stream.write(json.dumps(request).encode() + b'\n')
            stream.flush()
            answer = json.loads(stream.readline(1048576))
            if 'error' in answer:
                raise ValueError(answer['error'])
            return answer


def server_loop(address, ready, stop, dispatch):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(4)
            try:
                answer = dispatch(json.loads(self.rfile.readline(1048576)))
            except Exception as exc:
                answer = {'error': str(exc)}
            self.wfile.write(json.dumps(answer).encode() + b'\n')
    with socketserver.TCPServer(address, Handler) as server:
        server.timeout = .2
        ready.set()
        while not stop.is_set():
            server.handle_request()


def kdc_main(address, ready, stop, ka, kb):
    def dispatch(request):
        # A->KDC: identities and Ra; KDC->A: {Ra,B,Kab,TicketB}_Ka.
        if request['client'] != 'Alice' or request['server'] != 'Bob':
            raise ValueError('Unknown principal')
        key, sid = secrets.token_bytes(32), secrets.token_hex(16)
        ticket = {'client': 'Alice', 'server': 'Bob', 'key': b64(key),
                  'sid': sid, 'expires': time.time() + 120}
        return seal(ka, dict(ticket, nonce=request['nonce'],
                             ticket=seal(kb, ticket, 'ticket')), 'kdc-response')
    server_loop(address, ready, stop, dispatch)


def resource_main(address, ready, stop, kb):
    sessions, values, used_tickets = {}, {}, set()
    def dispatch(request):
        op = request['op']
        if op == 'TICKET':
            ticket = open_box(kb, request['ticket'], 'ticket')
            if ticket['server'] != 'Bob' or ticket['client'] != 'Alice' or ticket['expires'] <= time.time():
                raise ValueError('Invalid or expired ticket')
            sid = ticket['sid']
            if sid in used_tickets:
                raise ValueError('Ticket replay rejected')
            used_tickets.add(sid)
            challenge = secrets.randbits(128)
            sessions[sid] = {'key': unb64(ticket['key']), 'expires': ticket['expires'],
                             'challenge': challenge, 'authenticated': False, 'seen': set()}
            return {'sid': sid, 'box': seal(sessions[sid]['key'], {'rb': challenge}, 'challenge')}
        session = sessions[request['sid']]
        if session['expires'] <= time.time():
            raise ValueError('Session expired')
        key = session['key']
        if op == 'PROOF':
            proof = open_box(key, request['box'], 'proof')
            if session['authenticated'] or proof['rb_minus_one'] != session['challenge'] - 1:
                raise ValueError('Challenge rejected')
            session['authenticated'] = True
            return {'box': seal(key, {'ok': True}, 'proof-response')}
        if op != 'RPC' or not session['authenticated']:
            raise ValueError('Authenticate first')
        body = open_box(key, request['box'], 'rpc-request')
        nonce = body['nonce']
        if nonce in session['seen']:
            raise ValueError('RPC replay rejected')
        if body['method'] not in ('READ', 'WRITE') or not isinstance(body['key'], str):
            raise ValueError('Invalid operation')
        session['seen'].add(nonce)  # serialized server: consume before execution
        if body['method'] == 'WRITE':
            values[body['key']] = body['value']
        return {'box': seal(key, {'nonce': nonce, 'value': values.get(body['key'])}, 'rpc-response')}
    server_loop(address, ready, stop, dispatch)


def client_main(kdc, resource, ka, results):
    try:
        nonce = secrets.token_hex(16)
        response = open_box(ka, rpc(kdc, {'client': 'Alice', 'server': 'Bob', 'nonce': nonce}), 'kdc-response')
        assert response['nonce'] == nonce and response['server'] == 'Bob'
        key = unb64(response['key'])
        print('[KDC] Alice -> KDC -> Alice: nonce matched, session key received, ticket for Bob', flush=True)
        challenge = rpc(resource, {'op': 'TICKET', 'ticket': response['ticket']})
        sid = challenge['sid']
        rb = open_box(key, challenge['box'], 'challenge')['rb']
        proof = rpc(resource, {'op': 'PROOF', 'sid': sid,
                             'box': seal(key, {'rb_minus_one': rb - 1}, 'proof')})
        assert open_box(key, proof['box'], 'proof-response')['ok']
        print('[CLIENT] KDC nonce verified; Bob challenge answered; authenticated', flush=True)
        rpc_nonce = secrets.token_hex(16)
        packet = {'op': 'RPC', 'sid': sid, 'box': seal(key,
                  {'nonce': rpc_nonce, 'method': 'WRITE', 'key': 'Balance', 'value': 500}, 'rpc-request')}
        box = packet['box']
        print('[RPC] Alice -> Bob | AES-CBC | IV bytes:', len(unb64(box['iv'])),
              '| ciphertext (base64):', box['ciphertext'],
              '| HMAC-SHA256 (base64):', box['hmac'], flush=True)
        reply = open_box(key, rpc(resource, packet)['box'], 'rpc-response')
        assert reply == {'nonce': rpc_nonce, 'value': 500}
        print('[SERVER] AES-CBC + HMAC verified; Balance=500', flush=True)
        replay = tamper = False
        try:
            rpc(resource, packet)
        except ValueError as exc:
            replay = 'replay' in str(exc)
            print('[CHECK]', exc, flush=True)
        bad = json.loads(json.dumps(packet))
        data = bytearray(unb64(bad['box']['ciphertext']))
        data[0] ^= 1
        bad['box']['ciphertext'] = b64(data)
        try:
            rpc(resource, bad)
        except ValueError as exc:
            tamper = 'HMAC' in str(exc)
            print('[CHECK]', exc, flush=True)
        results.put({'write': reply['value'] == 500, 'replay': replay, 'tamper': tamper})
    except Exception as exc:
        results.put({'error': repr(exc)})


def demo():
    ctx = mp.get_context('spawn')
    ka, kb = secrets.token_bytes(32), secrets.token_bytes(32)
    reserves = [socket.socket() for _ in range(2)]
    for sock in reserves:
        sock.bind(('127.0.0.1', 0))
    addresses = [s.getsockname() for s in reserves]
    for sock in reserves:
        sock.close()
    stop, processes = ctx.Event(), []
    try:
        for target, address, keys in ((kdc_main, addresses[0], (ka,kb)), (resource_main, addresses[1], (kb,))):
            ready = ctx.Event()
            process = ctx.Process(target=target, args=(address, ready, stop, *keys))
            process.start()
            processes.append(process)
            if not ready.wait(10):
                raise RuntimeError('Server startup failed')
        queue = ctx.Queue()
        client = ctx.Process(target=client_main, args=(*addresses, ka, queue))
        client.start()
        processes.append(client)
        result = queue.get(timeout=20)
        print('[RESULT]', result, flush=True)
        if result != {'write': True, 'replay': True, 'tamper': True}:
            raise RuntimeError(result)
        return result
    finally:
        stop.set()
        for process in processes:
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join()


if __name__ == '__main__':
    demo()
