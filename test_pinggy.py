import subprocess
import sys
import time

cmd = [
    "ssh",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-p", "443",
    "-R", "0:127.0.0.1:8000",
    "tcp@free.pinggy.io"
]

print("Spawning SSH process...")
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

# Read character by character and print to console immediately
print("Reading output:")
start_time = time.time()
while time.time() - start_time < 10: # Read for 10 seconds
    char = proc.stdout.read(1)
    if not char:
        break
    sys.stdout.write(char)
    sys.stdout.flush()

proc.terminate()
print("\nDone.")
