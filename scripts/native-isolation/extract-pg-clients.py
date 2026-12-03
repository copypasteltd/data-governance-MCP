import hashlib,json,pathlib,zipfile
root=pathlib.Path('.runtime/native-pg-clients').resolve()
archive=root/'postgresql-17.11-5-windows-x64-binaries.zip'
expected='80379b2c04d51c30225532e0ae04509899141e9957ed096fe749d7fd9df8f82f'
h=hashlib.sha256()
with archive.open('rb') as f:
    for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
assert h.hexdigest()==expected,'Official checksum mismatch'
count=0
with zipfile.ZipFile(archive) as z:
    selected=[n for n in z.namelist() if n.startswith('pgsql/bin/') and n.count('/')==2 and (n.lower().endswith('.dll') or n.rsplit('/',1)[1] in ['pg_dump.exe','pg_restore.exe'])]
    assert any(n.endswith('/pg_dump.exe') for n in selected)
    for name in selected:
        target=root/pathlib.PurePosixPath(name)
        target.parent.mkdir(parents=True,exist_ok=True)
        with z.open(name) as src,target.open('wb') as dst:
            for chunk in iter(lambda:src.read(1024*1024),b''):dst.write(chunk)
        count+=1
print(json.dumps({'verified':True,'client_files':count,'sha256':expected}))
