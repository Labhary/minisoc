import time

LOG_FILE = "/var/log/auth.log"
UFW_LOG_FILE = "/var/log/ufw.log"
AUDIT_LOG_FILE = "/var/log/audit/audit.log"
DEFAULT_LIVE_LOG_FILES = (LOG_FILE, UFW_LOG_FILE, AUDIT_LOG_FILE)


def follow_logs(log_file=None, replay=False):
    log_files = normalize_log_files(log_file or default_log_files(replay))

    if replay:
        for path in log_files:
            with open(path, "r") as file:
                for line in file:
                    yield line
        return

    files = {}

    try:
        while True:
            for path in log_files:
                if path in files:
                    continue
                try:
                    file = open(path, "r")
                except FileNotFoundError:
                    continue
                file.seek(0, 2)
                files[path] = file

            for file in list(files.values()):
                while True:
                    line = file.readline()
                    if not line:
                        break
                    yield line

            time.sleep(0.5)
    finally:
        for file in files.values():
            file.close()


def default_log_files(replay=False):
    if replay:
        return (LOG_FILE,)
    return DEFAULT_LIVE_LOG_FILES


def normalize_log_files(log_file):
    if isinstance(log_file, (str, bytes)):
        return (log_file,)
    return tuple(log_file)
