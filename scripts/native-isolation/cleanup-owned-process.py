import ctypes,pathlib,json,sys
kernel=ctypes.WinDLL('kernel32',use_last_error=True)
psapi=ctypes.WinDLL('psapi',use_last_error=True)
expected=str(pathlib.Path(sys.argv[1]).resolve()).lower()
assert pathlib.Path(expected).name=='node.exe' and pathlib.Path(expected).parent.name=='code' and pathlib.Path(expected).parent.parent.name.startswith('ekg-native-adversarial-'),'Only an exact owned failed fixture executable is allowed'
# Exact previous failed test executable only; never terminate other Node/browser/app PIDs.
pids=(ctypes.c_ulong*32768)();needed=ctypes.c_ulong();psapi.EnumProcesses(pids,ctypes.sizeof(pids),ctypes.byref(needed));stopped=[]
kernel.OpenProcess.restype=ctypes.c_void_p
for pid in pids[:needed.value//4]:
    handle=kernel.OpenProcess(0x1000|1|0x100000,False,pid)
    if not handle:continue
    try:
        buffer=ctypes.create_unicode_buffer(32768);size=ctypes.c_ulong(len(buffer))
        if kernel.QueryFullProcessImageNameW(ctypes.c_void_p(handle),0,buffer,ctypes.byref(size)) and buffer.value.lower()==expected:
            if not kernel.TerminateProcess(ctypes.c_void_p(handle),76):raise RuntimeError('Owned stale child cleanup failed')
            kernel.WaitForSingleObject(ctypes.c_void_p(handle),5000);stopped.append(pid)
    finally:kernel.CloseHandle(ctypes.c_void_p(handle))
print(json.dumps({'exact_owned_stale_test_processes_stopped':stopped}))
