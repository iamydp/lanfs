import os, time, random
fd = os.open('/var/lib/lanfs_bench/fs_probe.bin', os.O_RDWR | os.O_CREAT, 0o644)
os.ftruncate(fd, 64 << 20)
b = os.urandom(4096)
for name, fn in (('fsync', os.fsync), ('fdatasync', os.fdatasync)):
    t = time.perf_counter()
    for i in range(200):
        os.pwrite(fd, b, random.randrange(16384) * 4096)
        fn(fd)
    print(name, round((time.perf_counter() - t) / 200 * 1000, 3), 'ms/op')
os.close(fd)
fd = os.open('/var/lib/lanfs_bench/fs_probe.bin', os.O_RDWR | os.O_DSYNC)
t = time.perf_counter()
for i in range(200):
    os.pwrite(fd, b, random.randrange(16384) * 4096)
print('O_DSYNC pwrite', round((time.perf_counter() - t) / 200 * 1000, 3), 'ms/op')
os.close(fd)
os.unlink('/var/lib/lanfs_bench/fs_probe.bin')
