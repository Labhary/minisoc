import time

LOG_FILE = "/var/log/auth.log"


def follow_logs(log_file=LOG_FILE, replay=False):
    with open(log_file, "r") as file:
        if replay:
            for line in file:
                yield line
            return

        file.seek(0, 2)

        while True:
            line = file.readline()

            if not line:
                time.sleep(0.5)
                continue

            yield line
