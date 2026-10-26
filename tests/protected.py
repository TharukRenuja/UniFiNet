#!/usr/bin/env python3
"""Protected proof audit parser checks; no elevation or ELF execution."""
import importlib.util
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

if __name__ == '__main__': unittest.main()
