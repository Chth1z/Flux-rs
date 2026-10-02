"""probe.py UID ADDRESS PORT: connect as UID and say what happened.

Three outcomes, and what each one means depends on the experiment:

  DELIVERED   a listener on this side of the experiment accepted the
              connection and reported the addresses it saw;
  no answer   the SYN went somewhere nothing replies from, or the reply
              never came back. The calling script says which;
  refused     the kernel answered connect() itself, with the errno shown.
"""
import errno
import os
import socket
import sys
import time

uid = int(sys.argv[1])
address = sys.argv[2]
port = int(sys.argv[3])
if uid:
    os.setgid(uid)
    os.setuid(uid)
family = socket.AF_INET6 if ':' in address else socket.AF_INET
connection = socket.socket(family, socket.SOCK_STREAM)
connection.settimeout(2.0)
started = time.time()
try:
    connection.connect((address, port))
    line = connection.recv(200).decode().strip()
    outcome = 'DELIVERED (%s)' % line
except socket.timeout:
    outcome = 'no answer within 2 s'
except OSError as error:
    outcome = 'refused at once: %s' % errno.errorcode.get(error.errno, error.errno)
print('  uid %-5d -> %-18s %s  [%.2fs]' % (uid, address, outcome, time.time() - started))
