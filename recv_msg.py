#!/usr/bin/env python3
import sys, struct
length = struct.unpack('<I', sys.stdin.buffer.read(4))[0]
print(sys.stdin.buffer.read(length).decode())
