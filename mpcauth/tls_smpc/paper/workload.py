"""Fixed SMTP transaction: 34-byte body, 165 total application bytes sent.

This is a declared experimental workload, not a claimed byte-for-byte copy of
the authors' unavailable SMTP transcript. TLS13 L=5 -> <=47 payload bytes.
"""
BODY=b'Your MPCAuth passcode is: 123456\r\n'
COMMANDS=(b'EHLO x\r\n',b'MAIL FROM:<sender@example.test>\r\n',b'RCPT TO:<alice@example.test>\r\n',b'DATA\r\n')
MESSAGE=b'Subject: MPCAuth\r\nX-Padding: '+b'x'*18+b'\r\n\r\n'+BODY+b'.\r\n'
TRANSACTION=tuple(zip(COMMANDS,(b'250 OK\r\n',)*3+(b'354 Go\r\n',)))+((MESSAGE,b'250 OK\r\n'),)
assert len(BODY)==34 and sum(len(request) for request,_ in TRANSACTION)==165

def chunks(value):return tuple(value[i:i+47] for i in range(0,len(value),47))

HEARTBEAT = ((b'NOOP\r\n', b'250 OK\r\n'),)
WORKLOADS = {'mail': TRANSACTION, 'heartbeat': HEARTBEAT}


def record_layout(transaction):
    return tuple(row for request,reply in transaction for row in
        (*(('send',len(c)) for c in chunks(request)),('receive',len(reply))))


LAYOUT = record_layout(TRANSACTION)
