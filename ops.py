"""Shared by the root-run maintenance scripts. Standard library only."""
from contextlib import contextmanager
import os, signal, sys, tempfile
from pathlib import Path

LOCK=Path("/run/gitprobe-ec2-ops.lock")


def grants(cfg):
    """Appsmith email -> (applicant, allowed target ids). Reads the single-target form too."""
    sc=cfg.get("appsmith_session") or {}
    users=sc.get("users",{})
    allowed=sc["targets"] if "targets" in sc else {sc.get("target"):list(users)}
    return {email:(user,{k for k,emails in allowed.items() if email in emails}) for email,user in users.items()}


def signals():
    return [getattr(signal,k) for k in ("SIGHUP","SIGTERM","SIGINT") if hasattr(signal,k)]


@contextmanager
def handled(handler):
    old={s:signal.signal(s,handler) for s in signals()}
    try:
        yield
    finally:
        for s,h in old.items():
            signal.signal(s,h)


@contextmanager
def exclusive():
    """One maintenance command at a time. A closed terminal or kill becomes KeyboardInterrupt."""
    def stop(*_):
        raise KeyboardInterrupt()
    if os.name!="posix":
        yield
        return
    import fcntl
    fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("另一个维护命令正在运行，请等它结束后再执行") from None
        with handled(stop):
            yield
    finally:
        os.close(fd)


class Quiet:
    """The terminal may be gone while files are being restored. Printing must not stop that."""
    def __init__(self,out):
        self.out=out

    def write(self,s):
        try:
            return self.out.write(s)
        except (OSError,ValueError):
            return len(s)

    def flush(self):
        try:
            self.out.flush()
        except (OSError,ValueError):
            pass


@contextmanager
def shield():
    """Finish a recovery even if the terminal closes or Ctrl+C is pressed."""
    out=sys.stdout
    sys.stdout=Quiet(out)
    try:
        with handled(signal.SIG_IGN):
            yield
    finally:
        sys.stdout=out


def replace(path,data,mode=0o644):
    """Write a whole file or nothing."""
    f=tempfile.NamedTemporaryFile(dir=path.parent,delete=False)
    try:
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(f.name,mode)
        os.replace(f.name,path)
    finally:
        Path(f.name).unlink(missing_ok=True)
