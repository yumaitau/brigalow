"""Initialise only the disposable Compose tokens; PINs generated at runtime."""
import os
import secrets
import subprocess
pin = secrets.token_hex(24)
so_pin = secrets.token_hex(24)
# The reconnect test has its own token, because it changes the PIN.
for label in ("brigalow-test", "brigalow-reconnect"):
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", label, "--pin", pin, "--so-pin", so_pin], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
env = os.environ.copy()
env["BRIGALOW_TEST_HSM_PIN"] = pin
env["BRIGALOW_TEST_HSM_MODULE"] = "/usr/lib/softhsm/libsofthsm2.so"
subprocess.run(["/crypto-tests", "--nocapture"], env=env, check=True)
subprocess.run(["/ca-tests", "--nocapture"], env=env, check=True)
subprocess.run(["/reconnect-tests", "--nocapture"], env=env, check=True)

with open(os.open("/tmp/recovery-pin", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as secret:
    secret.write(pin)
subprocess.run(["/recovery-tests"], env=env, check=True)
