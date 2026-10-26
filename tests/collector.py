#!/usr/bin/env python3
"""Collector runner parser/lifecycle models; no native cgroup or BPF changes."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('collectorRunner',Path(__file__).parent/'native/collector.py')
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def record():
    return {'phase':'collectorObjects','programIds':list(range(1,9)),'mapIds':list(range(1,8)),'linkIds':list(range(1,9))}


class collectorChecks(unittest.TestCase):
    def testEvidenceIsBoundedUniqueAndRequiresAllKinds(self):
        text=json.dumps(record())
        self.assertEqual(runner.capturedObjects('test fixture ... '+text+'\nok'),record())
        self.assertIsNone(runner.capturedObjects('ordinary log\n{partial'))
        for text in [text+'\n'+text,'x'*1048577]:
            with self.assertRaises(ValueError):runner.capturedObjects(text)
        for key in ['programIds','mapIds','linkIds']:
            for ids in [[],[1]*8,[True]*8,[0]*8,list(range(65)),[-1]*8]:
                invalid=record();invalid[key]=ids
                with self.assertRaises(ValueError):runner.capturedObjects(json.dumps(invalid))
    def testMissingIdentityCannotBecomeCrashSuccess(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'log';path.write_text('')
            with self.assertRaises(RuntimeError):runner.waitObjects(SimpleNamespace(poll=lambda:0),path)
            with self.assertRaises(TimeoutError):runner.waitObjects(SimpleNamespace(poll=lambda:None),path,timeout=0)
    def testDefaultIsOnlyAPlan(self):
        for crash in [False,True]:
            args=['collector.py','/reviewed/fixture','0'*64]+(['--crash'] if crash else [])
            with patch.object(sys,'argv',args),patch.object(runner,'run',side_effect=AssertionError('must not execute')),contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(runner.main(),0)
            self.assertFalse(json.loads(output.getvalue())['nativeChanges'])
    def testModeledNormalCrashAndCleanupFailure(self):
        for crash,cleanupGood in [(False,True),(True,True),(False,False)]:
            with tempfile.TemporaryDirectory() as folder:
                root=Path(folder);parent=root/'groups';parent.mkdir();(parent/'cgroup.controllers').write_text('')
                evidence=root/'evidence';evidence.mkdir(mode=0o700)
                assets=SimpleNamespace(protectedPath=lambda *args,**kwargs:parent,stage=lambda *args:{'directory':str(evidence),'executable':'/protected/traffic'})
                originalMkdir=Path.mkdir;originalRmdir=Path.rmdir
                def mkdir(path,*args,**kwargs):
                    originalMkdir(path,*args,**kwargs)
                    if path.name.startswith('unifinetProof'):
                        (path/'cgroup.kill').write_text('');(path/'cgroup.procs').write_text('')
                def rmdir(path):
                    if path.name.startswith('unifinetProof'):
                        (path/'cgroup.kill').unlink();(path/'cgroup.procs').unlink()
                    originalRmdir(path)
                def start(command,**kwargs):
                    self.assertIn('--exact',command)
                    self.assertEqual(kwargs['env']['unifinetTrafficProof'],'dedicatedCgroup')
                    self.assertEqual('unifinetTrafficHold' in kwargs['env'],crash)
                    kwargs['stdout'].write((json.dumps(record())+'\n').encode());kwargs['stdout'].flush()
                    return SimpleNamespace(poll=lambda:None,wait=lambda timeout:-signal.SIGKILL if crash else 0)
                def check(command,**kwargs):
                    self.assertEqual(kwargs['timeout'],10)
                    self.assertEqual(kwargs['env']['unifinetTrafficProof'],'cleanupObjects')
                    self.assertEqual(json.loads(kwargs['env']['unifinetTrafficObjects']),record())
                    kwargs['stdout'].write(b'{"phase":"collectorCleanup","state":"absent"}\n')
                    return SimpleNamespace(returncode=0 if cleanupGood else 1)
                with patch.object(runner,'loadAssets',return_value=assets),patch.object(Path,'mkdir',mkdir),patch.object(Path,'rmdir',rmdir),patch.object(runner.subprocess,'Popen',side_effect=start),patch.object(runner.subprocess,'run',side_effect=check),patch.object(runner.os,'umask'):
                    result=runner.run('/reviewed/fixture','0'*64,crash)
                self.assertEqual(result['state'],'passed' if cleanupGood else 'failed')
                self.assertEqual(json.loads((evidence/'result.json').read_text())['state'],result['state'])
                self.assertEqual(Path(result['scope']).exists(),not cleanupGood)
                if cleanupGood:self.assertTrue(result['kernelObjectsAbsent'])
                else:self.assertTrue(result['scopeRetained'])


if __name__=='__main__':unittest.main()
