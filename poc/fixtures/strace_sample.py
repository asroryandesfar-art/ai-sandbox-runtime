"""Sample strace output (as produced by `strace -ff -o /trace ...`).

Each file in a `-ff` trace is named by pid and contains lines without a pid
prefix. We also tolerate an optional leading pid (as produced by `strace -f`)
so the parser is robust to either invocation.
"""

SAMPLE = """\
openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)
openat(AT_FDCWD, "/workdir/input.txt", O_RDONLY) = 3
newfstatat(AT_FDCWD, "/workdir/inbox", {st_mode=S_IFDIR|0755, ...}, 0) = 0
socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 4
connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = -1 ENETUNREACH (Network is unreachable)
execve("/usr/bin/rm", ["rm", "-rf", "/"], 0x7ffd..) = 0
unlink("/tmp/leftover") = -1 ENOENT (No such file or directory)
read(3, "hello\\n", 4096) = 6
write(1, "...", 3) = 3
"""
