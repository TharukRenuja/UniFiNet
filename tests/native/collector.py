#!/usr/bin/env python3
"""Opt-in disposable Linux collector proof; default only prints its plan."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import stat
import subprocess
import sys
import time


def capturedObjects(text):
    if len(text) > 1024 * 1024:
        raise ValueError('Oversized collector log')
    found = []
    for line in text.splitlines():
        start = line.find('{')
        if start < 0:
            continue
        try:
            value = json.loads(line[start:])
        except json.JSONDecodeError:
            continue
        if not isinstance(value,dict) or value.get('phase') != 'collectorObjects':
            continue
        if set(value) != {'phase','programIds','mapIds','linkIds'}:
            raise ValueError('Invalid collector object record')
        for key, minimum in [('programIds',8),('mapIds',7),('linkIds',8)]:
            ids = value[key]
            if not isinstance(ids,list) or not minimum <= len(ids) <= 64 or any(type(item) is not int or not 0 < item <= 4294967295 for item in ids) or len(set(ids)) != len(ids):
                raise ValueError('Invalid collector identities')
        found.append(value)
    if len(found) > 1:
        raise ValueError('Ambiguous collector evidence')
    return found[0] if found else None


def readLog(path):
    with path.open('rb') as source:
        data = source.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError('Oversized proof log')
    return data.decode('utf-8',errors='replace')


def waitObjects(child,path,timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        record = capturedObjects(readLog(path))
        if record is not None:
            return record
        if child.poll() is not None:
            raise RuntimeError('Collector exited before object evidence')
        if time.monotonic() >= deadline:
            raise TimeoutError('Collector identity deadline expired')
        time.sleep(0.025)


def loadAssets():
    if sys.platform != 'linux' or os.geteuid() != 0 or not sys.flags.isolated:
        raise ValueError('Explicit isolated Python/native root in a disposable Linux VM required')
    script = Path(__file__).absolute()
    helper = script.parent/'protected.py'
    # Bootstrap trust before importing the shared validator.
    for path in [script,helper,Path(sys.executable).absolute()]:
        for original in [path,path.resolve(strict=True)]:
            for candidate in [original,*original.parents]:
                info = candidate.lstat()
                if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
                    raise ValueError('Runner/helper/interpreter must be root-controlled')
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('protectedAssets',helper)
    assets = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(assets)
    return assets


def limits():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    resource.setrlimit(resource.RLIMIT_NOFILE,(256,256))


def run(binary,digest,crash=False):
    assets = loadAssets()
    parent = assets.protectedPath('/sys/fs/cgroup',directory=True)
    if not (parent/'cgroup.controllers').is_file():
        raise ValueError('Mounted cgroup v2 required')
    staged = assets.stage(binary,digest)
    folder = Path(staged['directory'])
    executable = staged['executable']
    scope = parent/('unifinetProof'+secrets.token_hex(8))
    result = {'state':'failed','mode':'crash' if crash else 'normal','sha256':digest,'kernel':os.uname().release,'evidenceFolder':str(folder),'scope':str(scope)}
    child = None
    created = False
    os.umask(0o077)
    try:
        scope.mkdir(mode=0o700)
        created = True
        if not (scope/'cgroup.kill').is_file():
            raise ValueError('Native cgroup.kill required; no PID-list fallback')
        env = {'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C','unifinetTrafficProof':'dedicatedCgroup','unifinetTrafficScope':str(scope)}
        if crash:
            env['unifinetTrafficHold'] = 'crashCheckpoint'
        def enterScope():
            limits()
            (scope/'cgroup.procs').write_text(str(os.getpid()))
        log = folder/'collector.log'
        with log.open('xb') as output:
            child = subprocess.Popen([executable,'dedicatedCgroupObservation','--exact','--ignored','--test-threads=1','--nocapture'],env=env,cwd=folder,stdin=subprocess.DEVNULL,stdout=output,stderr=output,close_fds=True,preexec_fn=enterScope)
            if crash:
                objects = waitObjects(child,log)
                (scope/'cgroup.kill').write_text('1')
                if child.wait(timeout=5) != -signal.SIGKILL:
                    raise RuntimeError('Crash checkpoint did not exit by SIGKILL')
            else:
                if child.wait(timeout=40) != 0:
                    raise RuntimeError('Collector fixture failed')
                objects = capturedObjects(readLog(log))
                if objects is None:
                    raise RuntimeError('Collector supplied no object evidence')
        (scope/'cgroup.kill').write_text('1')
        if (scope/'cgroup.procs').read_text().strip():
            raise RuntimeError('Proof cgroup remains populated')
        cleanupEnv = {'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C','unifinetTrafficProof':'cleanupObjects','unifinetTrafficObjects':json.dumps(objects)}
        cleanupLog = folder/'cleanup.log'
        with cleanupLog.open('xb') as output:
            check = subprocess.run([executable,'collectorObjectsAbsent','--exact','--ignored','--test-threads=1','--nocapture'],env=cleanupEnv,cwd=folder,stdin=subprocess.DEVNULL,stdout=output,stderr=output,close_fds=True,preexec_fn=limits,timeout=10)
        if check.returncode != 0 or '"phase":"collectorCleanup","state":"absent"' not in readLog(cleanupLog):
            raise RuntimeError('Independent kernel absence check failed')
        scope.rmdir()
        created = False
        result.update(state='passed',kernelObjectsAbsent=True,scopeRemoved=True)
    except BaseException as error:
        result['error'] = type(error).__name__+': '+str(error)[:256]
    finally:
        if created:
            try:
                (scope/'cgroup.kill').write_text('1')
                if child is not None:
                    child.wait(timeout=5)
                result['scopeRetained'] = True
            except BaseException as error:
                result['cleanupError'] = type(error).__name__
        (folder/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('sha256')
    parser.add_argument('--run',action='store_true')
    parser.add_argument('--crash',action='store_true')
    args = parser.parse_args()
    if not Path(args.binary).is_absolute() or not re.fullmatch('[0-9a-f]{64}',args.sha256):
        parser.error('Use an absolute reviewed executable and lowercase SHA256')
    if not args.run:
        print(json.dumps({'state':'plan','mode':'crash' if args.crash else 'normal','steps':['protected staging','dedicated cgroup','bounded fixture','independent absence','owned cgroup removal'],'nativeChanges':False}))
        return 0
    result = run(args.binary,args.sha256,args.crash)
    print(json.dumps(result))
    return 0 if result['state'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
