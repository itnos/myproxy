"""Local checks for the web monitor. No real systemd actions or VPN access."""
import fcntl, os, subprocess as sp, sys, tempfile, threading
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import control as C

def tick(watch,n=1):
    for _ in range(n):
        watch.tick()

def test_probe():
    with patch.object(C.sp,'run') as runner:
        for rc,status,expected in [(0,b'401',None),(0,b'502','HTTP 502'),(28,b'000','curl 28'),
                                   (7,b'000','curl 7'),(52,b'000','curl 52'),(56,b'000','curl 56')]:
            runner.return_value=sp.CompletedProcess([],rc,status)
            assert C.web_error()==expected
        args=runner.call_args.args[0]
        assert args[-1]=='http://127.0.0.1:18787/private/admin.js'
        assert args[1:4]==['-q','--noproxy','*'] and args[args.index('--max-time')+1]=='2'
        assert runner.call_args.kwargs['timeout']==4
        runner.return_value=sp.CompletedProcess([],2,b'')
        try:C.web_error()
        except sp.CalledProcessError:pass
        else:raise AssertionError('Broken probe should be skipped')
    with patch.object(C.sp,'check_output') as command:
        for state,sub,expected in [('active','running','abc'),('inactive','dead',None),
                                   ('active','exited',None),('deactivating','stop-sigterm',None)]:
            command.return_value=f'InvocationID=abc\nActiveState={state}\nSubState={sub}\n'
            assert C.web_instance()==expected

def test_monitor(d):
    with ExitStack() as stack:
        def replace(obj,name,*args,**kw):
            return stack.enter_context(patch.object(obj,name,*args,**kw))
        replace(C.U,'LOCK',d/'installer')
        replace(C,'WEB_ATTEMPTS',d/'history')
        replace(C.T,'journal',return_value=d/'restore')
        updating=replace(C.U,'running',return_value=False)
        probe=replace(C,'web_error',return_value='curl 28')
        unit=replace(C,'web_instance',return_value='first')
        replace(C,'web_defaults')
        # Keep the test clock local to control.py, outside threading internals.
        clock=replace(C,'time')
        clock.monotonic.return_value=1000
        restart=replace(C.sp,'run')
        def verify_restart(argv,**options):
            assert argv==['systemctl','--job-mode=fail','try-restart','myproxy-web.service']
            assert options['timeout']<=110 and options['check']
            assert C.busy.locked() and not C.lock._is_owned()
            with C.U.LOCK.open('a') as fd:
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:pass
                else:raise AssertionError('Installer lock not held')
        restart.side_effect=verify_restart
        w=C.WebWatchdog()
        tick(w,2)
        probe.return_value=None
        tick(w)
        probe.return_value='HTTP 502'
        tick(w,2)
        assert w.failures==2 and not restart.called
        unit.return_value='second'
        tick(w)
        assert w.failures==1
        unit.return_value=None
        tick(w,4)  # A deliberate stop must remain stopped.
        assert not restart.called and w.failures==0
        unit.return_value='active'
        tick(w,2)
        with C.U.LOCK.open('a') as fd:
            fcntl.flock(fd,fcntl.LOCK_EX)
            tick(w,3)
            assert w.failures==0
        for flag in ('update','restore','busy'):
            tick(w,2)
            if flag=='update':
                updating.return_value=True
                tick(w)
                updating.return_value=False
            if flag=='restore':
                (d/'restore').touch()
                tick(w)
                (d/'restore').unlink()
            if flag=='busy':
                with C.busy:tick(w)
            assert w.failures==0 and not restart.called
        tick(w,2)
        with C.lock:
            t=threading.Thread(target=w.tick)
            t.start()
            t.join(1)
            assert not t.is_alive()
        assert w.failures==0 and not restart.called
        # Service was replaced just before the requested restart.
        unit.side_effect=['old','old','old','new']
        tick(w,3)
        unit.side_effect=None
        assert not restart.called
        tick(w,3)
        assert restart.call_count==1 and not C.busy.locked()
        assert (d/'history').stat().st_mode & 0o777==0o600
        clock.monotonic.return_value=1119
        w=C.WebWatchdog() # New controller process, same boot.
        tick(w,4)
        assert restart.call_count==1
        clock.monotonic.return_value=1120
        tick(w)
        assert restart.call_count==2
        clock.monotonic.return_value=1899
        tick(w,4)
        assert restart.call_count==2
        clock.monotonic.return_value=1900
        restart.side_effect=sp.TimeoutExpired('systemctl',110)
        try:tick(w)
        except sp.TimeoutExpired:pass
        else:raise AssertionError('Expected a bounded restart attempt')
        assert restart.call_count==3 and not C.busy.locked()
        tick(w,4)
        assert restart.call_count==3
        probe.return_value=None
        tick(w)
        assert not w.recovering and not w.failures and not w.limited

def test_config(d):
    with patch.object(C,'BASE',d),patch.object(C.sp,'check_output') as help_text:
        config=d/'gunicorn.conf.py'
        help_text.return_value=b'older version'
        C.web_defaults()
        assert not config.exists()
        help_text.return_value=b' --no-control-socket '
        C.web_defaults()
        assert config.read_text()=='control_socket_disable = True\n'
        assert config.stat().st_mode & 0o777==0o644
        config.write_text('custom')
        C.web_defaults()
        assert config.read_text()=='custom'
        config.unlink()
        config.symlink_to(d/'untouched')
        C.web_defaults()
        assert not (d/'untouched').exists()

if __name__=='__main__':
    test_probe()
    with tempfile.TemporaryDirectory() as tmp:
        test_monitor(Path(tmp))
        test_config(Path(tmp))
    print('PASS web probes, stable service, busy/maintenance guards, bounded restarts, safe Gunicorn defaults')
