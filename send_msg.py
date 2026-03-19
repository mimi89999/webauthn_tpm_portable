#!/usr/bin/env python3
import sys, struct
msg = sys.argv[1].encode() if len(sys.argv) > 1 else sys.stdin.read().strip().encode()
sys.stdout.buffer.write(struct.pack('<I', len(msg)) + msg)
