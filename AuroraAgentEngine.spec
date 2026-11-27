# -*- mode: python ; coding: utf-8 -*-
import os

ROOT = SPECPATH
AGENT_DIR = os.path.join(ROOT, 'agent')


a = Analysis(
    [os.path.join(AGENT_DIR, 'service.py')],
    pathex=[AGENT_DIR],
    binaries=[],
    datas=[],
    hiddenimports=['worker', 'win32timezone', 'acl', 'win32security'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='AuroraAgentEngine',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='AuroraAgentEngine',
)
