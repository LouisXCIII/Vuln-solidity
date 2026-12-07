"""memguard.py LIMIT_GB LOG -- cmd...: run cmd; every 15 s sum PSS of its process tree; SIGTERM the tree if PSS > LIMIT_GB
or system MemAvailable < 2 GB (protects the shared machine: Besu/OpenStack VMs). Replaces systemd-run --user (no user bus as deployer)."""
import sys, subprocess, time, psutil, os, signal
lim = float(sys.argv[1]) * 2**30; log = open(sys.argv[2], 'a'); cmd = sys.argv[sys.argv.index('--') + 1:]
p = subprocess.Popen(cmd, start_new_session=True); pp = psutil.Process(p.pid); peak = 0; last = 0
def w(m): log.write(time.strftime('%F %T ') + m + '\n'); log.flush()
w('start pid %d limit %.1f GB: %s' % (p.pid, lim / 2**30, ' '.join(cmd)))
while p.poll() is None:
    try:
        tot = 0
        for q in [pp] + pp.children(recursive=True):
            try: tot += q.memory_full_info().pss
            except psutil.Error: pass
        peak = max(peak, tot); av = psutil.virtual_memory().available
        if time.time() - last > 600:
            last = time.time(); w('pss %.2f GB peak %.2f GB | host avail %.2f GB swap used %.1f GB' % (tot / 2**30, peak / 2**30, av / 2**30, psutil.swap_memory().used / 2**30))
        if tot > lim or av < 2 * 2**30:
            w('KILL: pss %.2f GB avail %.2f GB' % (tot / 2**30, av / 2**30)); os.killpg(p.pid, signal.SIGTERM); time.sleep(20)
            if p.poll() is None: os.killpg(p.pid, signal.SIGKILL)
            break
    except psutil.Error: pass
    time.sleep(15)
w('exit rc %s peak pss %.2f GB' % (p.wait(), peak / 2**30)); sys.exit(p.returncode or 0)
