// Native Windows only; compiled locally, never a service. No firewall/global ACL changes.
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Principal;
public class WindowsIsolator {
 [StructLayout(LayoutKind.Sequential)] struct SECURITY_CAPABILITIES { public IntPtr Sid; public IntPtr Capabilities; public uint Count; public uint Reserved; }
 [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUPINFO { public int cb; public string reserved,desktop,title; public int x,y,cx,cy,xchars,ychars,fill; public int flags; public short show,reserved2; public IntPtr lpReserved2,input,output,error; }
 [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO info; public IntPtr attrs; }
 [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process,thread; public uint pid,tid; }
 [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ro,wo,oo,rt,wt,ot; }
 [StructLayout(LayoutKind.Sequential)] struct BASIC_LIMIT { public long processTime,jobTime; public uint flags; public UIntPtr minWS,maxWS; public uint active; public UIntPtr affinity; public uint priority,scheduling; }
 [StructLayout(LayoutKind.Sequential)] struct EXT_LIMIT { public BASIC_LIMIT basic; public IO_COUNTERS io; public UIntPtr processMemory,jobMemory,peakProcessMemory,peakJobMemory; }
 [StructLayout(LayoutKind.Sequential)] struct MEMORY { public uint cb,pageFaults; public UIntPtr peakWS,ws,peakPaged,paged,peakNonPaged,nonPaged,pagefile,peakPagefile; }
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name,string display,string desc,IntPtr caps,uint count,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
 [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr sa,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int cls,ref EXT_LIMIT value,uint len);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int cls,out EXT_LIMIT value,uint len,IntPtr ret);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr p,int n,int flags,ref IntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attr,IntPtr value,IntPtr size,IntPtr old,IntPtr ret);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder cmd,IntPtr psa,IntPtr tsa,bool inherit,uint flags,IntPtr env,string cwd,ref STARTUPINFOEX startup,out PROCESS_INFORMATION pi);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
 [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
 [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process,uint code);
 [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
 [DllImport("kernel32.dll")] static extern bool SetHandleInformation(IntPtr h,uint mask,uint flags);
 [DllImport("psapi.dll")] static extern bool GetProcessMemoryInfo(IntPtr process,ref MEMORY memory,uint size);
 [DllImport("kernel32.dll")] static extern bool GetProcessHandleCount(IntPtr process,out uint count);
 static void Need(bool ok) { if(!ok) throw new Exception("NATIVE_API_"+Marshal.GetLastWin32Error()); }
 static string Quote(string s) { var b=new StringBuilder(); b.Append((char)34); int slashes=0; foreach(char c in s){ if(c==(char)92){slashes++;continue;} if(c==(char)34){b.Append((char)92,slashes*2+1);b.Append(c);}else{b.Append((char)92,slashes);b.Append(c);}slashes=0;} b.Append((char)92,slashes*2);b.Append((char)34);return b.ToString(); }
 static void Acl(string folder,SecurityIdentifier sid,FileSystemRights rights) { var acl=Directory.GetAccessControl(folder); acl.AddAccessRule(new FileSystemAccessRule(sid,rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow)); Directory.SetAccessControl(folder,acl); }
 static long Number(Dictionary<string,object> p,string key) { return Convert.ToInt64(p[key]); }
 public static int Main(string[] args) {
  IntPtr sid=IntPtr.Zero,job=IntPtr.Zero,attrs=IntPtr.Zero,cap=IntPtr.Zero,handles=IntPtr.Zero,childPolicy=IntPtr.Zero,environment=IntPtr.Zero; PROCESS_INFORMATION pi=new PROCESS_INFORMATION();
  string profile="ekg-parser-"+Guid.NewGuid().ToString("N"), metrics=null; var json=new JavaScriptSerializer(); uint exit=1; string reason="NEEDS_NATIVE_ISOLATOR";
  ulong peakRss=0,peakCommit=0; long cpuUser=0,cpuKernel=0; uint peakHandles=0; long started=DateTime.UtcNow.Ticks; string stage="plan"; int nativeError=0;
  try {
   var p=json.Deserialize<Dictionary<string,object>>(File.ReadAllText(args[0])); metrics=(string)p["metrics"];
   string code=(string)p["code"],input=(string)p["inputDir"],temp=(string)p["temp"],node=(string)p["node"];
   stage="profile"; int hr=CreateAppContainerProfile(profile,profile,"Ephemeral no-network parser",IntPtr.Zero,0,out sid); if(hr<0) throw new Exception("NEEDS_NATIVE_ISOLATOR");
   stage="acl"; var identity=new SecurityIdentifier(sid); Acl(code,identity,FileSystemRights.ReadAndExecute); Acl(input,identity,FileSystemRights.ReadAndExecute); Acl(temp,identity,FileSystemRights.Modify);
   stage="job"; job=CreateJobObject(IntPtr.Zero,null); Need(job!=IntPtr.Zero);
   EXT_LIMIT limits=new EXT_LIMIT(); limits.basic.flags=0x2000|0x100|0x200|0x8|0x4|0x1; limits.basic.active=1; limits.basic.jobTime=Number(p,"cpuMs")*10000;
   limits.basic.minWS=(UIntPtr)(1024UL*1024); limits.basic.maxWS=(UIntPtr)(ulong)Number(p,"rssBytes"); limits.processMemory=(UIntPtr)(ulong)Number(p,"commitBytes"); limits.jobMemory=limits.processMemory;
   stage="job-limits"; Need(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(limits)));
   stage="attributes"; IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size); attrs=Marshal.AllocHGlobal(size); Need(InitializeProcThreadAttributeList(attrs,2,0,ref size));
   SECURITY_CAPABILITIES caps=new SECURITY_CAPABILITIES(); caps.Sid=sid; cap=Marshal.AllocHGlobal(Marshal.SizeOf(caps)); Marshal.StructureToPtr(caps,cap,false);
   Need(UpdateProcThreadAttribute(attrs,0,(IntPtr)0x20009,cap,(IntPtr)Marshal.SizeOf(caps),IntPtr.Zero,IntPtr.Zero));
   STARTUPINFOEX startup=new STARTUPINFOEX(); startup.info.cb=Marshal.SizeOf(startup); startup.info.flags=0x100; startup.attrs=attrs;
   startup.info.input=GetStdHandle(-10); startup.info.output=GetStdHandle(-11); startup.info.error=GetStdHandle(-12);
   handles=Marshal.AllocHGlobal(IntPtr.Size*3); IntPtr[] hs={startup.info.input,startup.info.output,startup.info.error}; for(int i=0;i<3;i++){Need(SetHandleInformation(hs[i],1,1));Marshal.WriteIntPtr(handles,i*IntPtr.Size,hs[i]);}
   Need(UpdateProcThreadAttribute(attrs,0,(IntPtr)0x20002,handles,(IntPtr)(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero));
   var command=new StringBuilder(Quote(node)); foreach(object a in (System.Collections.IEnumerable)p["args"]) command.Append(" "+Quote((string)a));
   var env=new SortedDictionary<string,string>(StringComparer.OrdinalIgnoreCase); env["SystemRoot"]=Environment.GetEnvironmentVariable("SystemRoot"); env["SystemDrive"]=Path.GetPathRoot(env["SystemRoot"]).TrimEnd((char)92);env["LOCALAPPDATA"]=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);env["TEMP"]=temp;env["TMP"]=temp;env["TMPDIR"]=temp;env["TZ"]="UTC";env["LANG"]="C.UTF-8";
   string block="";foreach(var e in env)block+=e.Key+"="+e.Value+"\0";block+="\0";environment=Marshal.StringToHGlobalUni(block);
   stage="create-process"; Need(CreateProcess(node,command,IntPtr.Zero,IntPtr.Zero,true,0x4|0x400|0x80000|0x08000000,environment,temp,ref startup,out pi));
   stage="assign-job"; Need(AssignProcessToJobObject(job,pi.process)); Need(ResumeThread(pi.thread)!=0xffffffff);
   reason="complete";
   while(WaitForSingleObject(pi.process,10)==0x102){
    MEMORY m=new MEMORY();m.cb=(uint)Marshal.SizeOf(m);if(GetProcessMemoryInfo(pi.process,ref m,m.cb)){peakRss=Math.Max(peakRss,m.peakWS.ToUInt64());peakCommit=Math.Max(peakCommit,m.peakPagefile.ToUInt64());}
    uint hc;if(GetProcessHandleCount(pi.process,out hc))peakHandles=Math.Max(peakHandles,hc);
    long pc,pe;GetProcessTimes(pi.process,out pc,out pe,out cpuKernel,out cpuUser);if(cpuUser/10000>Number(p,"cpuMs")){reason="PARSE_CPU_LIMIT";TerminateJobObject(job,77);break;}
    if(peakRss>(ulong)Number(p,"rssBytes")){reason="PARSE_RSS_LIMIT";TerminateJobObject(job,72);break;}
    if(hc>Number(p,"handles")){reason="PARSE_HANDLE_LIMIT";TerminateJobObject(job,73);break;}
    if((DateTime.UtcNow.Ticks-started)/10000>Number(p,"wallMs")){reason="PARSE_TIMEOUT";TerminateJobObject(job,74);break;}
   }
   WaitForSingleObject(pi.process,5000);GetExitCodeProcess(pi.process,out exit);
   MEMORY final=new MEMORY();final.cb=(uint)Marshal.SizeOf(final);if(GetProcessMemoryInfo(pi.process,ref final,final.cb)){peakRss=Math.Max(peakRss,final.peakWS.ToUInt64());peakCommit=Math.Max(peakCommit,final.peakPagefile.ToUInt64());}
   EXT_LIMIT accounting;if(QueryInformationJobObject(job,9,out accounting,(uint)Marshal.SizeOf(limits),IntPtr.Zero))peakCommit=Math.Max(peakCommit,accounting.peakJobMemory.ToUInt64());
   long created,exited;GetProcessTimes(pi.process,out created,out exited,out cpuKernel,out cpuUser);
   if(exit!=0 && reason=="complete")reason=cpuUser/10000>=Number(p,"cpuMs")*0.9?"PARSE_CPU_LIMIT":"PARSE_PROCESS_FAILED";
  }catch{nativeError=Marshal.GetLastWin32Error();reason="NEEDS_NATIVE_ISOLATOR";exit=75;}
  finally {
   if(job!=IntPtr.Zero){TerminateJobObject(job,76);CloseHandle(job);}if(pi.process!=IntPtr.Zero){TerminateProcess(pi.process,76);WaitForSingleObject(pi.process,5000);}if(pi.thread!=IntPtr.Zero)CloseHandle(pi.thread);if(pi.process!=IntPtr.Zero)CloseHandle(pi.process);
   if(attrs!=IntPtr.Zero){DeleteProcThreadAttributeList(attrs);Marshal.FreeHGlobal(attrs);}if(cap!=IntPtr.Zero)Marshal.FreeHGlobal(cap);if(handles!=IntPtr.Zero)Marshal.FreeHGlobal(handles);if(childPolicy!=IntPtr.Zero)Marshal.FreeHGlobal(childPolicy);if(environment!=IntPtr.Zero)Marshal.FreeHGlobal(environment);
   if(sid!=IntPtr.Zero)FreeSid(sid);DeleteAppContainerProfile(profile);
   if(metrics!=null)File.WriteAllText(metrics,json.Serialize(new {schema="ekg-native-metrics/v1",stage=stage,native_error=nativeError,reason=reason,exit_code=exit,peak_rss_bytes=peakRss,peak_job_commit_bytes=peakCommit,peak_handle_count=peakHandles,cpu_user_ms=cpuUser/10000,cpu_kernel_ms=cpuKernel/10000,wall_ms=(DateTime.UtcNow.Ticks-started)/10000,network="appcontainer-no-capabilities",subtree="job-active-process-limit-1",rss_enforcement="job-working-set-and-10ms-observed-limit",commit_enforcement="job-process-and-job-memory"}));
  }
  return exit==0?0:1;
 }
}
