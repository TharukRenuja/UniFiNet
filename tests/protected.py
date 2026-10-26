#!/usr/bin/env python3
"""Protected proof audit parser checks; no elevation or ELF execution."""
import importlib.util
import hashlib
import io
import os
from unittest.mock import patch
from pathlib import Path
import sys
import tempfile
import unittest
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("protectedAssets", Path(__file__).parent / "native/protected.py")
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)

class protectedChecks(unittest.TestCase):
    def testDependencySyntaxRejectsSearchAndPluginDirectives(self):
        headers = ' INTERP\n [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]'
        self.assertEqual(assets.elfReferences('(NEEDED) Shared library: [libc.so.6]',headers),(['libc.so.6'],['/lib64/ld-linux-x86-64.so.2']))
        self.assertEqual(assets.elfReferences('', ''),([],[]))
        for tag in ['RPATH','RUNPATH','AUDIT','DEPAUDIT','FILTER','AUXILIARY']:
            with self.assertRaises(ValueError): assets.elfReferences('('+tag+') x','')
        for dynamic, headers in [('(NEEDED) [../bad]',''),('(NEEDED) [x/y]',''),('(NEEDED) malformed',''),('', 'INTERP malformed'),('', '[Requesting program interpreter: relative]')]:
            with self.assertRaises(ValueError): assets.elfReferences(dynamic,headers)
    def testCacheKeepsEveryCandidateAndRejectsUnknownSyntax(self):
        self.assertEqual(assets.cacheEntries('2 libs found\n libc.so.6 (libc6,x86-64) => /lib64/libc.so.6\n libc.so.6 (libc6) => /lib/libc.so.6'),{'libc.so.6':['/lib64/libc.so.6','/lib/libc.so.6']})
        with self.assertRaises(ValueError): assets.cacheEntries('libc => relative')
    def testWritableParentAndRelativeInputAreRejected(self):
        with self.assertRaises(ValueError): assets.protectedPath('relative')
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'asset'; path.write_bytes(b'not executable')
            with self.assertRaises(ValueError): assets.protectedPath(str(path))
    def testHashMustBeExplicitAndMismatchDoesNotRunAsset(self):
        for value in ['', '0'*63, 'A'*64]:
            with self.assertRaises(ValueError): assets.audit('/usr/bin/true',value)
        with self.assertRaises(ValueError): assets.audit('/usr/bin/true','0'*64)

class stagingChecks(unittest.TestCase):
    def testPinnedSourceSurvivesRenameAndRefusesSpecialFiles(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'source'; path.write_bytes(b'reviewed')
            with assets.openSource(path) as source:
                path.rename(Path(folder)/'old')
                path.write_bytes(b'replaced')
                self.assertEqual(source.read(),b'reviewed')
            alias=Path(folder)/'alias'; alias.symlink_to(path)
            with self.assertRaises(ValueError): assets.openSource(alias)
            fifo=Path(folder)/'pipe'; os.mkfifo(fifo)
            with self.assertRaises(ValueError): assets.openSource(fifo)
            with patch.object(assets,'maxAssetBytes',2):
                with self.assertRaises(ValueError): assets.openSource(path)
    def testCopyChecksActualBytesAndRestrictsMode(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'asset'
            digest=hashlib.sha256(b'fixture').hexdigest()
            assets.copyVerified(io.BytesIO(b'fixture'),target,digest)
            self.assertEqual(target.read_bytes(),b'fixture')
            self.assertEqual(target.stat().st_mode & 0o777,0o500)
            with self.assertRaises(FileExistsError): assets.copyVerified(io.BytesIO(b'fixture'),target,digest)
            with self.assertRaises(ValueError): assets.copyVerified(io.BytesIO(b'changed'),Path(folder)/'bad',digest)
            with patch.object(assets,'maxAssetBytes',2):
                with self.assertRaises(ValueError): assets.copyVerified(io.BytesIO(b'large'),Path(folder)/'large',digest)
    def testIgnoredPermissionsCannotProduceSuccessfulStaging(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'asset'
            digest=hashlib.sha256(b'fixture').hexdigest()
            with patch.object(assets.os,'fchmod'):
                with self.assertRaises(ValueError): assets.copyVerified(io.BytesIO(b'fixture'),target,digest)
            source=Path(folder)/'source';source.write_bytes(b'fixture')
            staged=Path(folder)/'bad-stage';staged.mkdir(mode=0o755)
            with patch.object(assets.os,'geteuid',return_value=0),patch.object(assets,'protectedPath',side_effect=lambda path,**kwargs:Path(path)),patch.object(assets.tempfile,'mkdtemp',return_value=str(staged)),patch.object(assets,'audit') as audit:
                with self.assertRaises(ValueError):assets.stage(source,digest)
                audit.assert_not_called()
            self.assertFalse(staged.exists())
    def testStageIsExplicitAndRollsBackFailedAudit(self):
        with patch.object(assets.os,'geteuid',return_value=1000):
            with self.assertRaises(ValueError): assets.stage('/unread','0'*64)
        with tempfile.TemporaryDirectory() as folder:
            parent=Path(folder); source=parent/'source'; source.write_bytes(b'fixture')
            digest=hashlib.sha256(b'fixture').hexdigest()
            def protected(path,directory=False):
                return parent if str(path)=='/run' else Path(path)
            with patch.object(assets.os,'geteuid',return_value=0), patch.object(assets,'protectedPath',side_effect=protected):
                with patch.object(assets,'audit',side_effect=ValueError('fixture rejection')):
                    with self.assertRaises(ValueError): assets.stage(source,digest)
                self.assertEqual(list(parent.glob('unifinet-proof-*')),[])
                with patch.object(assets,'audit',return_value={'state':'audited','sha256':digest,'fileCount':1}):
                    result=assets.stage(source,digest)
                staged=Path(result['executable'])
                self.assertEqual(staged.read_bytes(),b'fixture')
                self.assertEqual(staged.parent.stat().st_mode & 0o777,0o700)
                self.assertEqual(result['state'],'staged')

if __name__ == '__main__': unittest.main()
